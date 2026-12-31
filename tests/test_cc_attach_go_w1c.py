"""W1c: an attached Claude Code session's cell runs on the Go ipc-proxy when ipc.impl go is chosen (A4SX_IPC_PROXY_IMPL,
else the config; `cell attach` has no flag for it). The Go binary comes from A4SX_IPC_PROXY_BIN and must answer
`mesh-capabilities` with mesh mode, --mesh-cell and claude_attach; one that can't is refused, never replaced by
Python. The "is the running proxy ours" check reads the Go proxy's own identity (impl, exe, exe_sha, client_version)
in its state file: the same binary and version is kept, anything else of this cell is replaced."""
from __future__ import annotations

import hashlib
import json
import os
import sys

import pytest

from tests.test_cli_ipc_proxy_impl_m1 import POSIX, _fake_go, _fresh, amdx  # noqa: F401
from tests.test_cc_attach_cli import IID

GO_CAPS = {"impl": "go", "version": "0.1.0", "mesh": [], "cell": True, "claude_attach": True, "client_info": True}
PID, START = 31337, "777"


@pytest.fixture
def mesh_caps():
    return dict(GO_CAPS, mesh=[amdx.MESH_PROTO])


@POSIX
def test_ipc_impl_go_picks_the_go_binary_for_an_attached_cell(tmp_path, monkeypatch, mesh_caps, capsys):
    go = _fake_go(tmp_path, caps=mesh_caps)
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, go)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: pytest.fail("the Python ipc-proxy was chosen"))
    assert amdx._cell_attach_proxy_file(None) == go
    assert amdx._MESH_PROXY_CAPS[go]["claude_attach"] is True
    assert "unpinned Go proxy" in capsys.readouterr().err   # the testing-only warning, as for a launch


def test_python_stays_the_default(monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: "/x/ipc_proxy-abc.py")
    assert amdx._cell_attach_proxy_file(None) == "/x/ipc_proxy-abc.py"
    assert amdx._cell_attach_proxy_file({"ipc": {"impl": "py"}}) == "/x/ipc_proxy-abc.py"


@POSIX
@pytest.mark.parametrize("missing", ["claude_attach", "cell", "mesh"])
def test_a_go_binary_without_what_attach_needs_is_refused_not_replaced(tmp_path, monkeypatch, mesh_caps, missing):
    caps = dict(mesh_caps)
    caps.pop(missing)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path, caps=caps))
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: pytest.fail("replaced by Python"))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_file({"ipc": {"impl": "go"}})
    msg = str(e.value)
    assert msg.startswith("config ipc.impl go asks for the Go ipc-proxy, but ")
    assert "can't serve Claude Code sessions yet" in msg and amdx.IPC_TEXT_GO_FIX_CAP in msg
    assert amdx.IPC_IMPL_FLAG not in msg   # `cell attach` has no such flag
    assert msg.endswith(f"or run `{amdx.PROG} config set ipc.impl py`")


def test_no_go_binary_set_is_refused_with_the_attach_wording(monkeypatch):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_file(None)
    msg = str(e.value)
    assert msg.startswith(f"{amdx.IPC_IMPL_ENV}=go asks for the Go ipc-proxy, but {amdx.IPC_BIN_ENV} is not set")
    assert "so this cell's ipc-proxy doesn't start" in msg and msg.endswith(f", or unset {amdx.IPC_IMPL_ENV}")


def test_a_launch_keeps_its_own_wording(monkeypatch):
    e = amdx._ipc_go_refuse(f"{amdx.IPC_IMPL_FLAG} go", "x")
    assert "so the launch stops here" in str(e) and amdx.IPC_IMPL_FLAG + " py" in str(e)


def test_the_go_note_is_gone():
    assert not hasattr(amdx, "CELL_ATTACH_TEXT_GO_IMPL") and not hasattr(amdx, "_CELL_ATTACH_GO_SAID")


# ---- the foreign check with the Go identity ---------------------------------------------------------------------------
@pytest.fixture
def running(monkeypatch):
    """One live proxy of the cell (pid PID) whose argv names the cell; its state file is the test's."""
    facts = {"argv": ["/x/a4sx-ipc-proxy", "run", "--mesh-cell", IID], "mine": True}
    real = amdx._proc_facts
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: ({"argv": facts["argv"], "ppid": 1, "start": START,
                                                           "mine": facts["mine"]} if pid == PID else real(pid)))
    return facts


def _go_state(exe, sha, version=None):
    return {"pid": PID, "proc_start": START, "impl": "go", "exe": exe, "exe_sha": sha,
            "client_version": amdx.__version__ if version is None else version}


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def test_the_same_go_binary_and_version_is_kept(running, tmp_path, monkeypatch):
    b = tmp_path / "a4sx-ipc-proxy"
    b.write_bytes(b"go build 1")
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, str(b))
    assert amdx._cell_attach_proxy_foreign(_go_state(str(b), _sha(b)), IID) is False


@pytest.mark.parametrize("change", ["exe", "sha", "version", "rebuilt"])
def test_another_go_build_or_version_is_replaced(running, tmp_path, monkeypatch, change):
    b = tmp_path / "a4sx-ipc-proxy"
    b.write_bytes(b"go build 1")
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, str(b))
    st = _go_state(str(b), _sha(b))
    if change == "exe":
        other = tmp_path / "other"
        other.write_bytes(b"go build 1")
        st["exe"] = str(other)
    elif change == "sha":
        st["exe_sha"] = "0" * 64
    elif change == "version":
        st["client_version"] = "0.0.1"
    else:
        b.write_bytes(b"go build 2")   # the binary was replaced since that proxy started
    assert amdx._cell_attach_proxy_foreign(st, IID) is True


def test_a_python_proxy_is_replaced_when_go_is_chosen_and_the_other_way_round(running, tmp_path, monkeypatch):
    b = tmp_path / "a4sx-ipc-proxy"
    b.write_bytes(b"go build 1")
    py_state = {"pid": PID, "proc_start": START, "python": sys.executable, "proxy_sha": amdx.IPC_PROXY_SHA,
                "client_version": amdx.__version__}
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, str(b))
    assert amdx._cell_attach_proxy_foreign(py_state, IID) is True
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "py")
    assert amdx._cell_attach_proxy_foreign(_go_state(str(b), _sha(b)), IID) is True
    assert amdx._cell_attach_proxy_foreign(py_state, IID) is False   # Python chosen, the same build: kept


@pytest.mark.parametrize("who", ["other_cell", "other_user"])
def test_another_cells_or_users_go_proxy_is_never_touched(running, tmp_path, monkeypatch, who):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "py")
    if who == "other_cell":
        running["argv"] = ["/x/a4sx-ipc-proxy", "run", "--mesh-cell", "ins_" + "9" * 32]
    else:
        running["mine"] = False
    assert amdx._cell_attach_proxy_foreign(_go_state("/x/a4sx-ipc-proxy", "0" * 64), IID) is False


def test_the_want_go_check_never_raises(monkeypatch):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "nonsense")
    assert amdx._cell_attach_want_go(None) is None
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.delenv(amdx.IPC_BIN_ENV, raising=False)
    assert amdx._cell_attach_want_go(None) is None


def test_the_texts_are_cell01s_verbatim():
    src = open(amdx.__file__, encoding="utf-8").read()
    for name in ("IPC_TEXT_GO_REFUSED_ATTACH", "IPC_TEXT_GO_NO_ATTACH", "IPC_TEXT_GO_KEEPS_PY"):
        i = src.index(f"\n{name} = ")
        stamp = "texts-M1-2" if name == "IPC_TEXT_GO_KEEPS_PY" else "texts-M1-1"
        assert f"tester-approved (cell01, 2026-12-18), verbatim — cell01 {stamp}" in src[max(0, i - 300):i], name
    assert amdx.IPC_TEXT_GO_KEEPS_PY == (
        "{src} asks for the Go ipc-proxy, but {why}. This cell keeps running on its current ipc-proxy for now; {prog} "
        "switches only once the new Go ipc-proxy can serve it. Fix: {fix}{unset}")
    assert amdx.IPC_TEXT_GO_NO_ATTACH.format(path="P").count("claude_attach") == 1


# ---- texts-M1-1: probe first, then switch ---------------------------------------------------------------------
@pytest.fixture(params=["python", "older_go"])
def py_running(request, monkeypatch, tmp_path):
    """A live proxy of the cell, foreign now that this Go binary is chosen: a Python one, or an older Go build
    stopping it is recorded."""
    st = {"pid": PID, "proc_start": START, "python": sys.executable, "proxy_sha": amdx.IPC_PROXY_SHA,
          "client_version": amdx.__version__}
    if request.param == "older_go":
        st = _go_state("/old/a4sx-ipc-proxy", "0" * 64, version="0.0.1")
    rec = {"stopped": False, "started": False}
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None if rec["stopped"] else st)
    monkeypatch.setattr(amdx, "_cell_attach_proxy_foreign", lambda live, iid: True)
    monkeypatch.setattr(amdx, "_cell_attach_stop_mark", lambda iid, on: None)

    def stop(live, iid):
        rec["stopped"] = True
    monkeypatch.setattr(amdx, "_cell_attach_stop_foreign", stop)

    def argv(entry):
        rec["started"] = True
        raise amdx.ConfigError("stop here")   # the start itself is not what these tests look at
    monkeypatch.setattr(amdx, "_cell_attach_proxy_argv", argv)
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    return rec


@POSIX
def test_a_go_binary_that_cant_serve_the_cell_leaves_the_running_proxy_running(py_running, tmp_path, monkeypatch,
                                                                             mesh_caps, capsys):
    caps = dict(mesh_caps)
    caps.pop("claude_attach")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path, caps=caps))
    assert amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"}) == {"pid": PID}
    assert py_running == {"stopped": False, "started": False}
    err = capsys.readouterr().err
    assert f"{amdx.IPC_IMPL_ENV}=go asks for the Go ipc-proxy, but the Go ipc-proxy at " in err
    assert "This cell keeps running on its current ipc-proxy for now;" in err
    assert err.rstrip().endswith(f"Fix: {amdx.IPC_TEXT_GO_FIX_CAP}, or unset {amdx.IPC_IMPL_ENV}")


@pytest.mark.parametrize("how", ["unset", "nonexistent", "config_go_unset", "bad_impl_env"])
def test_no_go_binary_at_all_also_leaves_the_running_proxy_running(py_running, monkeypatch, capsys, how):
    """M1b review B1: Go chosen and no usable binary, A4SX_IPC_PROXY_BIN unset included (from the env or from the
    config), or an unknown A4SX_IPC_PROXY_IMPL: the running proxy is never stopped first."""
    if how == "nonexistent":
        monkeypatch.setenv(amdx.IPC_BIN_ENV, "/nonexistent/a4sx-ipc-proxy")
    else:
        monkeypatch.delenv(amdx.IPC_BIN_ENV, raising=False)
    if how == "config_go_unset":
        monkeypatch.delenv(amdx.IPC_IMPL_ENV, raising=False)
        monkeypatch.setattr(amdx, "_load_config", lambda p: {"ipc": {"impl": "go"}})
    if how == "bad_impl_env":
        monkeypatch.setenv(amdx.IPC_IMPL_ENV, "gox")
    assert amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"}) == {"pid": PID}
    assert py_running == {"stopped": False, "started": False}
    err = capsys.readouterr().err
    if how == "bad_impl_env":
        assert f"{amdx.IPC_IMPL_ENV}" in err and "gox" in err
    else:
        assert "This cell keeps running on its current ipc-proxy for now;" in err
        assert (f"{amdx.IPC_BIN_ENV} is not set" in err) == (how != "nonexistent")


def test_with_python_chosen_a_foreign_proxy_is_replaced_without_a_go_probe(py_running, monkeypatch):
    """The probe is for Go only: Python chosen, an older proxy is replaced as before."""
    monkeypatch.delenv(amdx.IPC_IMPL_ENV, raising=False)
    monkeypatch.setattr(amdx, "_load_config", lambda p: {})
    monkeypatch.setattr(amdx, "_cell_attach_proxy_file", lambda cfg=None: pytest.fail("probed Go"))
    amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"})
    assert py_running == {"stopped": True, "started": True}


@POSIX
def test_a_go_binary_that_can_serve_it_replaces_the_running_proxy(py_running, tmp_path, monkeypatch, mesh_caps):
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path, caps=mesh_caps))
    amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"})
    assert py_running == {"stopped": True, "started": True}


def test_with_no_proxy_running_a_failing_go_binary_fails_closed(monkeypatch, tmp_path):
    """Case 4: nothing runs, the Go binary can't: the cell's proxy doesn't start (T1), never Python instead."""
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: pytest.fail("fell back to Python"))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_file(None)
    assert "so this cell's ipc-proxy doesn't start" in str(e.value)


# The Go proxy's runtime mesh self-test (Go #3371): a build whose mesh mode can't run on this OS leaves "mesh" out of
# `mesh-capabilities` and names the failed step in "mesh_unavailable". The probe-before-replace reads that as "can't
# serve the cell": a running proxy keeps running (T1b), and nothing new is started (T1).
@POSIX
@pytest.mark.parametrize("why", ["hardening", "key_intake"])
def test_a_go_binary_whose_mesh_self_test_failed_leaves_the_running_proxy_running(py_running, tmp_path, monkeypatch,
                                                                                mesh_caps, capsys, why):
    caps = dict(mesh_caps)
    caps.pop("mesh")
    caps["mesh_unavailable"] = why
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path, caps=caps))
    assert amdx._cell_attach_start_proxy({"instance_id": IID, "name": "reviewer"}) == {"pid": PID}
    assert py_running == {"stopped": False, "started": False}
    err = capsys.readouterr().err
    assert "This cell keeps running on its current ipc-proxy for now;" in err
    assert err.rstrip().endswith(f"Fix: {amdx.IPC_TEXT_GO_FIX_CAP}, or unset {amdx.IPC_IMPL_ENV}")


@POSIX
@pytest.mark.parametrize("why", ["hardening", "key_intake"])
def test_a_go_binary_whose_mesh_self_test_failed_is_refused_not_replaced(tmp_path, monkeypatch, mesh_caps, why):
    caps = dict(mesh_caps)
    caps.pop("mesh")
    caps["mesh_unavailable"] = why
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path, caps=caps))
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: pytest.fail("replaced by Python"))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_file({"ipc": {"impl": "go"}})
    msg = str(e.value)
    assert "so this cell's ipc-proxy doesn't start" in msg and amdx.IPC_TEXT_GO_FIX_CAP in msg

