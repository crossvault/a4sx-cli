"""#2309 I1: inside a cell's shell `a4sx` wasn't on the PATH, though the cell's own instructions name
`a4sx cell diagnose`. The installer's launcher folder goes first on the cell's PATH when it holds a4sx.cmd."""
from __future__ import annotations

from tests._builders import load_python_module
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_win_cell_path_2309", cache=False)


def _bindir(tmp_path, monkeypatch, with_cmd=True):
    b = tmp_path / "Programs" / "a4sx"
    b.mkdir(parents=True)
    if with_cmd:
        (b / "a4sx.cmd").write_text('@"C:\\\\P\\\\python.exe" "C:\\\\a4sx\\\\amdx.py" %*\\r\\n')
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", str(b))
    return str(b)


def test_the_launcher_folder_goes_last_on_the_cells_path(tmp_path, monkeypatch):
    b = _bindir(tmp_path, monkeypatch)
    env = {"Path": r"C:\\Windows\\system32;C:\\Tools"}
    amdx._win_cell_path(env)
    assert env == {"Path": r"C:\\Windows\\system32;C:\\Tools;" + b}, "last, the key as it was (Windows keeps Path)"
    amdx._win_cell_path(env)
    assert env["Path"].count(b) == 1, "once"


def test_already_there_or_no_launcher_changes_nothing(tmp_path, monkeypatch):
    b = _bindir(tmp_path, monkeypatch)
    env = {"PATH": "C:\\\\X;" + b.upper() + "\\\\"}
    before = dict(env)
    amdx._win_cell_path(env)
    assert env == before
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", str(tmp_path / "nowhere"))
    env = {"PATH": "C:\\\\X"}
    amdx._win_cell_path(env)
    assert env == {"PATH": "C:\\\\X"}


def test_the_launch_calls_it_on_windows_only():
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    i = src.index("    if pf_win():   # #2309 I1 (cell01)")
    assert "_win_cell_path(child_env)" in src[i:i + 200]


def test_a_relative_folder_is_never_added(tmp_path, monkeypatch):
    """Review: a relative A4SX_BIN_DIR would resolve against the cell's project folder."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a4sx.cmd").write_text("x")
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", ".")
    env = {"PATH": "C:\\X"}
    amdx._win_cell_path(env)
    assert env == {"PATH": "C:\\X"}


def test_a_cell_start_writes_the_git_bash_launcher_too():
    """`a4sx update` from 0.59.13 or older runs the OLD update code, which writes no sh launcher, so
    the first Windows cell start writes it (only when missing or stale), and a failure never stops the start."""
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    i = src.index("    if pf_win():   # #2309 I1 (cell01)")
    block = src[i:src.index("    if mesh is not None:", i)]
    assert "_win_cell_path(child_env)" in block
    assert "try:" in block and "_win_sh_launchers_ensure()" in block and "except OSError:" in block


def test_the_ensure_at_a_cell_start_writes_a_missing_launcher_once(tmp_path, monkeypatch):
    py, script = tmp_path / "python.exe", tmp_path / "amdx.py"
    py.write_text("x")
    script.write_text("x")
    b = tmp_path / "bin"
    b.mkdir()
    (b / "a4sx.cmd").write_text(f'@"{py}" "{script}" %*\r\n', encoding="ascii")
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", str(b))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._win_sh_launchers_ensure() == [str(b / "a4sx")]
    assert amdx._win_sh_launchers_ensure() == [], "a current one is left alone"


def test_diagnose_shows_the_date_of_a_delivery_from_another_day():
    import time
    now = int(time.time())
    doc = {"v": 1, "agent": "c", "cli": amdx.__version__, "at": "x", "launch": {"cell": "c"}, "rules": None,
           "errors": [], "meshes": [{"mesh_id": "msh_x", "instance_id": "ins_a", "traffic": "open", "publish": {},
                                     "peers": [], "other_sessions": 0,
                                     "deliveries": [{"at": now - 3 * 86400, "dir": "out", "peer": "bob", "msg_id": "m1",
                                                     "status": "delivered"},
                                                    {"at": now, "dir": "out", "peer": "bob", "msg_id": "m2",
                                                     "status": "delivered"}]}]}
    text = "\n".join(amdx._cell_diag_report(doc, None, False))
    assert time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(now - 3 * 86400)) + " to" in text
    assert "    " + time.strftime("%H:%M:%SZ", time.gmtime(now)) + " to" in text


def test_the_launcher_ensure_never_writes_into_a_relative_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "python.exe").write_text("x")
    (tmp_path / "amdx.py").write_text("x")
    (tmp_path / "a4sx.cmd").write_text(f'@"{tmp_path / "python.exe"}" "{tmp_path / "amdx.py"}" %*\r\n', encoding="ascii")
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", ".")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._win_sh_launchers_ensure() == [] and not (tmp_path / "a4sx").exists()


def test_a_delivery_without_a_time_shows_a_question_mark():
    doc = {"v": 1, "agent": "c", "cli": amdx.__version__, "at": "x", "launch": {"cell": "c"}, "rules": None,
           "errors": [], "meshes": [{"mesh_id": "msh_x", "instance_id": "ins_a", "traffic": "open", "publish": {},
                                     "peers": [], "other_sessions": 0,
                                     "deliveries": [{"dir": "out", "peer": "bob", "msg_id": "m1", "status": "delivered"}]}]}
    text = "\n".join(amdx._cell_diag_report(doc, None, False))
    assert "    ? to   bob" in text and "1970" not in text
