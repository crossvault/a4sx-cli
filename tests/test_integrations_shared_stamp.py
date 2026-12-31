"""Stamp freshness, AST self-containment, secret-pattern parity, and fail-loudly tests
for `tools/stamp_integrations_shared.py` and `integrations/antigravity/sdk-cell/_vendored_shared.py`.
"""
from __future__ import annotations

import ast
import json
import pathlib
import re
import shutil
import subprocess
import sys

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parent.parent
STAMP_TOOL = ROOT / "tools" / "stamp_integrations_shared.py"
CLI_AMDX = ROOT / "cli" / "amdx.py"
VENDORED_SDK = ROOT / "integrations" / "antigravity" / "sdk-cell" / "_vendored_shared.py"


def _load_module(path: pathlib.Path, mod_name: str):
    return load_python_module(path, mod_name, cache=False, register=True)


def test_stamp_check_exits_zero() -> None:
    proc = subprocess.run(
        [sys.executable, str(STAMP_TOOL), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"stamp --check failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"


def test_vendored_shared_ast_self_contained_and_header_markers() -> None:
    text = VENDORED_SDK.read_text(encoding="utf-8")
    assert "GENERATED — DO NOT EDIT" in text
    assert "tools/stamp_integrations_shared.py" in text
    assert "python tools/stamp_integrations_shared.py" in text
    assert "AMDX_SLICE_SHA256" in text
    assert "AMDX_ENV_CRED_SLICE_SHA256" in text
    assert "HAP_PEER_PART_SHA256" in text
    assert "RATE_GATE_SHA256" in text
    assert "# === BEGIN AMDX ENV CREDENTIAL VARS SLICE (cli/amdx.py) ===" in text
    assert "# === END AMDX ENV CREDENTIAL VARS SLICE ===" in text
    assert "# === BEGIN TEMPORARY HAP SECTION (removes when ipc_proxy validates HAP) ===" in text
    assert "# === END TEMPORARY HAP SECTION ===" in text

    tree = ast.parse(text)
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import in _vendored_shared.py: {alias.name!r}"
                assert top not in ("amdx", "integrations", "cli")
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import forbidden in _vendored_shared.py"
            assert node.module is not None
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"non-stdlib from-import in _vendored_shared.py: {node.module!r}"
            assert top not in ("amdx", "integrations", "cli")


def test_vendored_shared_isolated_python_I_parity_and_regex_families(tmp_path: pathlib.Path) -> None:
    # Copy ONLY _vendored_shared.py into an isolated temp dir with ZERO repo on sys.path.
    isolated_file = tmp_path / "_vendored_shared.py"
    shutil.copy2(VENDORED_SDK, isolated_file)

    probe = (
        "import importlib.util, json, re, sys\n"
        f"p = {str(isolated_file)!r}\n"
        "spec = importlib.util.spec_from_file_location('_vendored_shared', p)\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "str_exports = {k: getattr(mod, k) for k in dir(mod) if isinstance(getattr(mod, k), str) and (k.startswith('_SR_') or k.startswith('SR_'))}\n"
        "v2_rx = re.compile(r'(?<![A-Za-z0-9+/_-])(?:' + mod._SR_V2_KEYS + r')(?![A-Za-z0-9+/=_-])')\n"
        "a4sx_rx = mod._SR_A4SX_TOKEN\n"
        "samples = {\n"
        "  'openai': 'tok sk-' 'proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd end',\n"
        "  'google_aiza': 'key AIzaSyTestFakeKey1234567890abcdefghijk0 end',\n"
        "  'oauth_ya29': 'tok ya29.a0AfH6SMB0123456789abcdefXYZ end',\n"
        "  'refresh_1': 'tok 1//0gAbCdEfGhIjKlMnOpQrStUvWxYz0123456789 end',\n"
        "  'gocspx': 'sec GOCSPX-AbCdEfGhIjKlMnOpQrSt012345 end',\n"
        "  'groq': 'key gsk_AbCdEfGhIjKlMnOpQrStUvWx012345 end',\n"
        "  'xai': 'key xai-AbCdEfGhIjKlMnOpQrStUvWx012345 end',\n"
        "}\n"
        "hits = {k: bool(v2_rx.search(v)) for k, v in samples.items()}\n"
        "hits['a4sx_mpc'] = bool(a4sx_rx.search('code a4sx_mpc_ABCDEFGHIJKLMNOPQRSTUV end'))\n"
        "near_misses = {\n"
        "  'bearer_bond_market': bool(v2_rx.search('bearer bond market')),\n"
        "  'short_aiza': bool(v2_rx.search('AIzaShort123')),\n"
        "  'plain_prose': bool(v2_rx.search('hello world from normal text')),\n"
        "  'word_xai_body': bool(mod._sr_key_like_body('api-reference-v2-2024-guide')),\n"
        "}\n"
        "print(json.dumps({'str_exports': str_exports, 'hits': hits, 'near_misses': near_misses}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"python -I isolated import failed:\n{proc.stderr}"
    data = json.loads(proc.stdout)

    # Every extracted _SR_*/SR_* string matches cli/amdx.py's exact runtime value!
    amdx_mod = _load_module(CLI_AMDX, "_amdx_for_stamp_parity")
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_tool_for_parity")
    expected_str_keys = [
        name for name in stamp_mod.AMDX_SECRET_ALLOWLIST
        if isinstance(getattr(amdx_mod, name), str)
    ]
    assert len(expected_str_keys) >= 15
    for key in expected_str_keys:
        assert key in data["str_exports"], f"Missing {key} in _vendored_shared.py"
        assert data["str_exports"][key] == getattr(amdx_mod, key), f"Parity drift on {key}"

    # Every real-looking key family matches
    for fam, matched in data["hits"].items():
        assert matched is True, f"Expected secret family {fam} to match"

    # PEM private key also verified against sdk_cell's SecretRedactor + near-miss "bearer bond market"
    sdk_dir = str(ROOT / "integrations" / "antigravity" / "sdk-cell")
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    import sdk_cell  # noqa: E402

    redactor = sdk_cell.SecretRedactor()
    assert redactor.contains_secret("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----")
    assert not redactor.contains_secret("bearer bond market")
    assert redactor.scrub_str("bearer bond market") == "bearer bond market"

    # Near-misses MUST NOT match
    for label, matched in data["near_misses"].items():
        assert matched is False, f"Near-miss {label} should NOT have matched"


def test_slice_only_hash_ignores_unrelated_amdx_changes_and_detects_sr_changes() -> None:
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_tool_hash_test")
    orig_amdx = CLI_AMDX.read_text(encoding="utf-8")

    _, h_orig = stamp_mod.render_vendored_shared(amdx_text=orig_amdx)

    # Unrelated CLI change (e.g. version comment / variable) MUST NOT change AMDX_SLICE_SHA256
    bumped_amdx = orig_amdx + "\n_UNRELATED_CLI_VERSION_BUMP = '0.999.0'\n"
    _, h_bumped = stamp_mod.render_vendored_shared(amdx_text=bumped_amdx)
    assert h_bumped["AMDX_SLICE_SHA256"] == h_orig["AMDX_SLICE_SHA256"]

    # Editing an allowlisted _SR_V2* constant MUST change AMDX_SLICE_SHA256
    changed_sr = orig_amdx.replace(
        '_SR_V2_PFX = r"sk-(?:proj|svcacct|admin|or-v1)-|AIza|ya29\\.|1//|GOCSPX-|gsk_|xai-"',
        '_SR_V2_PFX = r"sk-(?:proj|svcacct|admin|or-v1)-|AIza|ya29\\.|1//|GOCSPX-|gsk_|xai-|newpfx_"',
        1,
    )
    assert changed_sr != orig_amdx
    _, h_changed = stamp_mod.render_vendored_shared(amdx_text=changed_sr)
    assert h_changed["AMDX_SLICE_SHA256"] != h_orig["AMDX_SLICE_SHA256"]


def test_extractor_fails_loudly_on_missing_renamed_duplicate_or_unextracted_dependency() -> None:
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_tool_neg_test")
    orig_amdx = CLI_AMDX.read_text(encoding="utf-8")

    # 1. Missing / renamed _SR_V2* symbol fails loudly (never silent empty hash!)
    renamed_amdx = orig_amdx.replace("_SR_V2_KEYS =", "_SR_V2_KEYS_RENAMED =", 1)
    assert renamed_amdx != orig_amdx
    with pytest.raises(stamp_mod.StampExtractionError, match="missing allowlisted symbol"):
        stamp_mod.extract_amdx_slice(renamed_amdx)

    # 2. Missing symbol in custom allowlist fails loudly
    with pytest.raises(stamp_mod.StampExtractionError, match="missing allowlisted symbol"):
        stamp_mod.extract_amdx_slice(orig_amdx, (*stamp_mod.AMDX_SECRET_ALLOWLIST, "_SR_DOES_NOT_EXIST"))

    # 3. Duplicated top-level definition fails loudly
    dup_amdx = orig_amdx + '\n_SR_V2_PFX = "duplicate"\n'
    with pytest.raises(stamp_mod.StampExtractionError, match="duplicate/ambiguous"):
        stamp_mod.extract_amdx_slice(dup_amdx)

    # 4. Unextracted module-level dependency fails loudly
    bad_dep_src = (
        '_SR_V2_PFX = "abc"\n'
        '_SR_V2_KEYS = _SR_V2_PFX + _UNEXTRACTED_EXTERNAL_HELPER\n'
    )
    with pytest.raises(stamp_mod.StampExtractionError, match="unextracted module-level name"):
        stamp_mod.extract_amdx_slice(bad_dep_src, ("_SR_V2_PFX", "_SR_V2_KEYS"))


def test_behavioral_parity_catches_later_runtime_mutation_in_amdx(tmp_path: pathlib.Path) -> None:
    """Blocker #6: a later `_SR_V2_KEYS += ...` mutation in cli/amdx.py MUST fail behavioral parity!"""
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_tool_behavioral_test")
    mutated_amdx = tmp_path / "amdx_mutated.py"
    orig_amdx = CLI_AMDX.read_text(encoding="utf-8")
    # Static slice extraction still extracts the original `_SR_V2_KEYS = ...`,
    # while runtime execution mutates `_SR_V2_KEYS` later in the module!
    mutated_amdx.write_text(orig_amdx + '\n_SR_V2_KEYS += "|mutated_runtime_prefix_[0-9]{20}"\n', encoding="utf-8")

    with pytest.raises(stamp_mod.StampExtractionError, match="behavioral parity drift"):
        stamp_mod.verify_behavioral_parity(amdx_path=mutated_amdx, vendored_path=VENDORED_SDK)

    # Also catches runtime drift in _mesh_env_cred_vars() (even if MESH_ENV_CRED_NAMES stays identical)!
    mutated_env_amdx = tmp_path / "amdx_mutated_env.py"
    mutated_env_amdx.write_text(
        orig_amdx + '\ndef _mesh_env_cred_vars():\n    return ("A4SX_SESSION", "EXTRA_SECRET")\n',
        encoding="utf-8",
    )
    with pytest.raises(stamp_mod.StampExtractionError, match="behavioral parity drift"):
        stamp_mod.verify_behavioral_parity(amdx_path=mutated_env_amdx, vendored_path=VENDORED_SDK)


def test_mesh_env_cred_vars_stamped_parity_and_fail_loudly_on_missing() -> None:
    amdx_mod = _load_module(CLI_AMDX, "_amdx_env_cred_parity")
    vendored_mod = _load_module(VENDORED_SDK, "_vendored_env_cred_parity")
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_env_cred_parity")

    expected = amdx_mod._mesh_env_cred_vars()
    assert vendored_mod.mesh_env_cred_vars() == expected
    assert "A4SX_SESSION" in expected
    assert "AGENT_MDX_API_KEY" in expected
    assert "EMIT_TOKEN_FILE" in expected

    # Missing / renamed _mesh_env_cred_vars fails loudly!
    orig_amdx = CLI_AMDX.read_text(encoding="utf-8")
    renamed = orig_amdx.replace("def _mesh_env_cred_vars", "def _mesh_env_cred_vars_moved", 1)
    with pytest.raises(stamp_mod.StampExtractionError, match="missing allowlisted symbol"):
        stamp_mod.extract_amdx_slice(renamed, stamp_mod.AMDX_ENV_CRED_ALLOWLIST)


def test_target_registry_supports_custom_single_section_subset(tmp_path: pathlib.Path) -> None:
    """R4-4: TARGET_REGISTRY cleanly renders & checks per-target section subsets (e.g. a4sx-mesh env-cred only)."""
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_registry_subset_test")
    assert len(stamp_mod.TARGET_REGISTRY) >= 1
    assert stamp_mod.TARGET_REGISTRY[0].name == "sdk-cell"

    subset_path = tmp_path / "a4sx_mesh_env_only.py"
    subset_target = stamp_mod.StampTarget(
        name="a4sx-mesh-demo",
        output_path=subset_path,
        sections=("amdx_env_creds",),
        parity_symbols=stamp_mod.AMDX_ENV_CRED_ALLOWLIST,
        optional=False,
    )
    hashes = stamp_mod.stamp_target(subset_target)
    assert list(hashes.keys()) == ["AMDX_ENV_CRED_SLICE_SHA256"]

    text = subset_path.read_text(encoding="utf-8")
    assert "mesh_env_cred_vars = _mesh_env_cred_vars" in text
    assert "_SR_V2_KEYS" not in text
    assert "validate_peer_part" not in text
    assert "SlidingHourlyRateGate" not in text

    # Freshness + live python -I behavioral parity check passes for the subset target!
    ok, msg = stamp_mod.check_target(subset_target)
    assert ok is True, msg

    # Tampering the subset file is caught as stale!
    subset_path.write_text(text + "\n# tampered\n", encoding="utf-8")
    ok_stale, stale_msg = stamp_mod.check_target(subset_target)
    assert ok_stale is False and "stale" in stale_msg

    # Non-stdlib or relative import in stamped target fails AST check directly inside check_target()!
    for bad_import in ("import requests\n", "from cli import amdx\n", "from . import helper\n"):
        subset_path.write_text(bad_import + text, encoding="utf-8")
        with pytest.raises(stamp_mod.StampExtractionError, match="import"):
            stamp_mod.check_target(subset_target)
    subset_path.write_text(text, encoding="utf-8")

    # Unknown section fails loudly!
    bad_target = stamp_mod.StampTarget(
        name="bad",
        output_path=tmp_path / "bad.py",
        sections=("no_such_section",),
        parity_symbols=(),
    )
    with pytest.raises(stamp_mod.StampExtractionError, match="unknown section"):
        stamp_mod.render_target(bad_target)


def test_shared_hap_and_rate_gate_fail_loudly_on_unimported_symbol_like_ordered_dict() -> None:
    """Blocker #6: adding e.g. `OrderedDict()` in HAP or rate_gate without header import MUST fail loudly!"""
    stamp_mod = _load_module(STAMP_TOOL, "_stamp_tool_shared_ast_test")
    hap_src = (ROOT / "integrations" / "shared" / "hap" / "peer_part.py").read_text(encoding="utf-8")
    rate_src = (ROOT / "integrations" / "shared" / "rate_gate.py").read_text(encoding="utf-8")

    # 1. Using OrderedDict without importing it in header fails AST dependency closure
    bad_hap = hap_src + "\ndef _bad_use():\n    return OrderedDict()\n"
    with pytest.raises(stamp_mod.StampExtractionError, match="OrderedDict"):
        stamp_mod.render_vendored_shared(hap_text=bad_hap)

    # 2. Importing OrderedDict from collections (not in generated header) fails loudly
    bad_rate = rate_src.replace("from collections import deque", "from collections import deque, OrderedDict")
    with pytest.raises(stamp_mod.StampExtractionError, match="OrderedDict"):
        stamp_mod.render_vendored_shared(rate_gate_text=bad_rate)
