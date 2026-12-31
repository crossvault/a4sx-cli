"""A Claude Code settings file saved with a UTF-8 BOM (Windows PowerShell's default) is read like any other.

Before, the launched cell's reader decoded it as plain UTF-8, so the BOM made it "not JSON": the layer counted as
missing and a person's `crossSessionInbound: "hold"` in it was ignored (fail open). #3303 fixed the same on the attach
path; this is the launch side (_mesh_settings_json, _mesh_settings_layer, _ipc_settings_ask_answer,
_ipc_user_settings_warnings) and a4sx's own config file."""
from __future__ import annotations

import json
import pathlib

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_settings_bom", cache=False)
BOM = b"\xef\xbb\xbf"


def _write(p: pathlib.Path, obj, bom=True):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes((BOM if bom else b"") + json.dumps(obj).encode("utf-8"))


@pytest.fixture
def layers(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "user-claude"))
    return tmp_path


def test_a_bom_settings_file_is_json(layers):
    p = layers / "user-claude" / "settings.json"
    _write(p, {"crossSessionInbound": "hold"})
    assert amdx._mesh_settings_json(str(p)) == {"crossSessionInbound": "hold"}
    p.write_bytes(BOM)                                        # a BOM and nothing else: an empty layer
    assert amdx._mesh_settings_json(str(p)) == {}


@pytest.mark.parametrize("where, kind", [("user-claude/settings.json", "user"),
                                         (".claude/settings.local.json", "user"),
                                         (".claude/settings.json", "strict")])
def test_a_bom_hold_is_honoured(layers, where, kind):
    _write(layers / where, {"crossSessionInbound": "hold"})
    inbound, _mode, _u, _s = amdx._mesh_inbound_read(str(layers))
    assert "hold" in inbound[kind]
    assert amdx._ipc_launch_hint_detail([], None, False) == ("hold", kind)


def test_a_bom_layer_is_not_counted_as_broken(layers):
    p = layers / ".claude" / "settings.json"
    _write(p, {"permissions": {"defaultMode": "default"}})
    assert amdx._mesh_settings_layer(str(p)) == amdx._mesh_settings_layer(str(_plain(layers)))


def _plain(layers):
    p = layers / "plain" / "settings.json"
    _write(p, {"permissions": {"defaultMode": "default"}}, bom=False)
    return p


def test_a_bom_bypass_mode_is_seen(layers):
    _write(layers / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    assert amdx._ipc_settings_ask_answer(str(layers)) == amdx.IPC_WORKS_UNASKED


def test_a_bom_a4sx_config_loads(tmp_path, monkeypatch):
    p = tmp_path / "config.json"
    _write(p, {"version": amdx.CONFIG_VERSION})
    monkeypatch.setattr(amdx, "_config_path", lambda a=None: (str(p), True))
    assert amdx._load_config() is not None


def test_a_bom_user_settings_file_still_warns(layers):
    """Review N3: _ipc_user_settings_warnings reads the person's settings.json, BOM or not."""
    _write(layers / "user-claude" / "settings.json", {"apiKeyHelper": "/bin/true", "env": {"ANTHROPIC_MODEL": "x"}})
    warns = amdx._ipc_user_settings_warnings()
    assert len(warns) == 2 and "apiKeyHelper" in warns[0] and "ANTHROPIC_MODEL" in warns[1]


def test_config_set_on_a_bom_config_file(tmp_path, capsys):
    """Review N3: `config set` on a file saved with a BOM changes the field (written back without one)."""
    import types
    p = tmp_path / "config.json"
    _write(p, {"version": amdx.CONFIG_VERSION})
    a = types.SimpleNamespace(action="set", key="ipc.auto_allow_messages", value="true", config=str(p))
    assert amdx.cmd_config(a) == 0, capsys.readouterr().err
    raw = p.read_bytes()
    assert not raw.startswith(BOM)
    assert json.loads(raw)["ipc"]["auto_allow_messages"] is True
    assert amdx.cmd_config(types.SimpleNamespace(action="show", key=None, value=None, config=str(p))) == 0
def test_a_bom_agy_settings_file_is_read_and_updated(tmp_path):
    """_agy_own_settings_update reads a BOM'd agy settings.json (and BOM-only as {}), keeping existing keys."""
    if amdx.pf_win():
        pytest.skip("POSIX dir_fd settings.json path")
    home = tmp_path / "agy-home"
    app_dir = home / ".gemini" / amdx.AGY_OWN_APP_DATA_DIR
    app_dir.mkdir(parents=True, mode=0o700)
    home.chmod(0o700)
    (home / ".gemini").chmod(0o700)
    settings = app_dir / "settings.json"
    _write(settings, {"theme": "dark", "toolPermission": "auto-run"})
    settings.chmod(0o600)

    seen_cur = {}
    def _inspect_and_add(cur):
        seen_cur.update(cur)
        out = dict(cur)
        out["addedByTest"] = True
        return out

    amdx._agy_own_settings_update(str(home), _inspect_and_add)
    assert seen_cur == {"theme": "dark", "toolPermission": "auto-run"}
    raw = settings.read_bytes()
    assert not raw.startswith(BOM)
    assert json.loads(raw) == {"theme": "dark", "toolPermission": "auto-run", "addedByTest": True}

    # BOM-only file counts as an empty JSON object, not broken JSON
    settings.write_bytes(BOM)
    settings.chmod(0o600)
    seen_empty = []
    amdx._agy_own_settings_update(str(home), lambda cur: (seen_empty.append(cur), None)[1])
    assert seen_empty == [{}]


def test_a_bom_agy_approve_refuses_bad_key(tmp_path):
    """_agy_approve_settings_check does not ignore or misclassify a BOM'd agy settings.json."""
    if amdx.pf_win():
        pytest.skip("POSIX dir_fd settings.json path")
    home = tmp_path / "agy-home-approve"
    app_dir = home / ".gemini" / amdx.AGY_OWN_APP_DATA_DIR
    app_dir.mkdir(parents=True, mode=0o700)
    home.chmod(0o700)
    (home / ".gemini").chmod(0o700)
    settings = app_dir / "settings.json"
    _write(settings, {"permissions": {"allow": ["Bash(*)"]}})
    settings.chmod(0o600)

    with pytest.raises(SystemExit) as exc:
        amdx._agy_approve_settings_check(str(home))
    assert "permissions" in str(exc.value)


def test_a_bom_enable_all_project_mcp_servers_is_still_refused(layers):
    """_mesh_auto_mcp_setting refuses enableAllProjectMcpServers even when settings.json has a UTF-8 BOM."""
    _write(layers / ".claude" / "settings.json", {"enableAllProjectMcpServers": True})
    msg = amdx._mesh_auto_mcp_setting(str(layers))
    assert msg is not None and "enableAllProjectMcpServers" in msg


def test_a_bom_read_small_json_and_local_login_warning(layers):
    """N1: _read_small_json decodes UTF-8 BOM so local-login warnings and credential checks see the file."""
    p = layers / "user-claude" / "settings.json"
    _write(p, {"apiKeyHelper": "/bin/true"})
    assert amdx._read_small_json(str(p)) == {"apiKeyHelper": "/bin/true"}
    warns = amdx._local_login_settings_warnings(str(layers))
    assert any("apiKeyHelper" in w for w in warns)


def test_a_bom_mesh_settings_problems_parses_layer(tmp_path, monkeypatch):
    """N2: ipc_proxy.mesh_settings_problems decodes a UTF-8 BOM settings layer instead of failing to read it."""
    ipc_proxy = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_settings_bom", cache=False)
    xdg = tmp_path / "xdg"
    key_root = tmp_path / "keys"
    key_root.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    settings = tmp_path / "layer.json"
    base_layer = {
        "sandbox": {
            "enabled": True,
            "failIfUnavailable": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyRead": [
                    str(key_root.resolve()),
                    str(xdg.resolve()),
                ],
            },
        },
    }
    _write(settings, base_layer)
    problems = ipc_proxy.mesh_settings_problems(str(settings), str(key_root), None)
    assert "the session's settings layer can't be read" not in problems
    if not amdx.pf_win():
        assert problems == []

    bad_layer = dict(base_layer, enableAllProjectMcpServers=True)
    _write(settings, bad_layer)
    bad_problems = ipc_proxy.mesh_settings_problems(str(settings), str(key_root), None)
    assert "enableAllProjectMcpServers is set" in bad_problems
