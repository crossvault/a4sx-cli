"""pnp G3: `a4sx mesh admin-key <mesh> --out FILE`: a mesh:admin key pinned to that one mesh.

One device login (the owner or an admin approves it in the browser and sees the server's consent: the key can only
tighten). The key is written to a NEW file with mode 600 and never shown; a reply that isn't exactly that key is
revoked and nothing is stored; refused inside a cell, and before anything is asked when --out can't be used."""
from __future__ import annotations

from tests._builders import load_python_module
import os
import pathlib
import stat
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_admin_key_pnp", cache=False)

MESH = "msh_" + "1" * 32
KEY = "ge_read_" + "a" * 52


def _reply(**over):
    r = {"token": KEY, "token_type": "library", "token_id": "lib_9", "scopes": ["mesh:admin"], "meshes": [MESH],
         "scope": {"meshes": [MESH]}}
    r.update(over)
    return r


@pytest.fixture
def env(monkeypatch, tmp_path):
    seen = types.SimpleNamespace(bodies=[], revoked=[], calls=[])
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    monkeypatch.setattr(amdx, "_mesh_resolve_id", lambda a, ref: MESH)
    seen.reply = _reply()

    def login(base, body, no_browser, what="mesh pairing", again=None):
        seen.bodies.append((body, what, again))
        return seen.reply
    monkeypatch.setattr(amdx, "_mesh_device_login", login)
    monkeypatch.setattr(amdx, "_mesh_revoke_quiet", lambda base, key: seen.revoked.append(key))
    monkeypatch.setattr(amdx, "_mesh_revoke_quiet_session", lambda base, s: seen.revoked.append(s))

    def http(method, base, path, token=None, **kw):
        seen.calls.append((method, path, token))
        return 200, {"mesh_id": MESH, "name": "pnp"}
    monkeypatch.setattr(amdx, "_http", http)
    return seen


def _ns(tmp_path, **kw):
    d = dict(mesh="pnp", out=str(tmp_path / "pnp.key"), days=None, label=None, no_browser=True)
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_the_key_goes_to_a_new_0600_file_and_is_never_shown(env, tmp_path, capsys):
    assert amdx.cmd_mesh_admin_key(_ns(tmp_path)) == 0
    body, what, again = env.bodies[0]
    assert body["token_type"] == "library" and body["scopes"] == ["mesh:admin"] and body["meshes"] == [MESH]
    assert body["expires_in_days"] == 90 and what == "admin key" and "mesh admin-key pnp --out" in again
    f = tmp_path / "pnp.key"
    assert f.read_text() == KEY + "\n" and (sys.platform == "win32" or stat.S_IMODE(f.stat().st_mode) == 0o600)
    out = capsys.readouterr()
    assert KEY not in out.out + out.err
    assert "a key that can only tighten «pnp» (" + MESH + ") is in" in out.out and "lasts 90 days" in out.out
    assert f"mesh guard serve --mesh {MESH} --key-file" in out.out
    assert not env.revoked


def test_an_existing_file_is_never_written_over_and_nothing_is_asked(env, tmp_path):
    (tmp_path / "pnp.key").write_text("old")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path))
    assert "already exists" in str(e.value) and not env.bodies
    assert (tmp_path / "pnp.key").read_text() == "old"


def test_a_missing_folder_is_refused_before_asking(env, tmp_path):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path, out=str(tmp_path / "nope" / "pnp.key")))
    assert "doesn't exist; create it first" in str(e.value) and not env.bodies


@pytest.mark.parametrize("days", [0, 366, -1])
def test_days_bounds(env, tmp_path, days):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path, days=days))
    assert "--days takes 1 to 365" in str(e.value) and not env.bodies


@pytest.mark.parametrize("over", [{"scopes": ["mesh:admin", "mesh:join"]}, {"scopes": ["mesh:join"]},
                                  {"meshes": [MESH, "msh_" + "2" * 32]}, {"meshes": []},
                                  {"scope": {"meshes": ["msh_" + "2" * 32]}}, {"binding": "pairing"},
                                  {"token_type": "session"}])
def test_anything_but_exactly_that_key_is_revoked_and_nothing_stored(env, tmp_path, over):
    env.reply = _reply(**over)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path))
    assert "it was revoked and nothing was stored" in str(e.value)
    assert env.revoked == [KEY] and not (tmp_path / "pnp.key").exists()


def test_refused_inside_a_cell(env, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "claude-code")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path))
    assert "never inside a cell" in str(e.value) and not env.bodies


def test_the_pairing_texts_are_unchanged():
    import inspect
    src = inspect.getsource(amdx._mesh_device_login)
    assert 'what: str = "mesh pairing"' in src
    assert "{'pairing' if what == 'mesh pairing' else what}" in src



def test_a_failed_write_leaves_no_half_file(env, tmp_path, monkeypatch):
    real = amdx.os.fdopen

    def broken(fd, mode="r", *a, **k):
        f = real(fd, mode, *a, **k)

        class W:
            def __enter__(self):
                return self

            def __exit__(self, *x):
                f.close()

            def fileno(self):
                return f.fileno()

            def write(self, _):
                raise OSError(28, "No space left on device")
        return W()
    monkeypatch.setattr(amdx.os, "fdopen", broken)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_admin_key(_ns(tmp_path))
    assert "it was revoked on the server" in str(e.value)
    assert env.revoked == [KEY] and not (tmp_path / "pnp.key").exists()


def test_admin_key_skips_fchmod_on_windows(env, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.delattr(amdx._pf_os, "fchmod", raising=False)
    assert amdx.cmd_mesh_admin_key(_ns(tmp_path)) == 0
    assert (tmp_path / "pnp.key").read_text() == KEY + "\n"
