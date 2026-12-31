"""M2b-1c: `cell diagnose` and `mesh cell stop` of the Go a4sx CLI against cli/amdx.py, byte for byte.

Both CLIs run in one IsolatedCliEnv (tests/cli_contract) on the same files; the exit status, stdout, stderr, the
HTTP calls (a stub attached proxy) and the files each run leaves are compared. Where the output carries what a
test can't make equal for both runs (the pid of a fake launch each run stops anew, the second a document is made,
a snapshot's age, herdr's --seq), the values are replaced by placeholders before the comparison (`_norm`).

The fake launches are processes this test starts itself (a script named a4sx.py running `launch --cell`, its
child a fake ipc-proxy), registered in a fresh island's registry; nothing else is ever signalled. The Go binary is
built with the Python CLI's version (-X cli.Version), so the `cli` field and the report's version line compare too.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

from tests.cli_contract import IsolatedCliEnv, StubRegistryServer
from tests.cli_contract.env import CliResult, kill_exact_process, mkdir_private, read_proc_start, write_private_text

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"

CELL_KEY = "ge_read_" + "c" * 52
MESH_1 = "msh_" + "0" * 31 + "1"
MESH_2 = "msh_" + "0" * 31 + "2"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32
IID_P = "ins_" + "a" * 32
OLD_TS = "2026-01-02T03:04:05Z"
OLD_EPOCH = 1767323045
TOKEN = "f" * 64


def _go():
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def go_cli():
    from tests._builders import build_go_binary

    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    ver = re.search(r'^__version__ = "([^"]+)"', (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8"), re.M).group(1)
    ldflags = f"-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli.Version={ver}"
    return [str(build_go_binary("./cmd/a4sx", go_bin=_go(), mod_dir=MOD, ldflags=ldflags, timeout=600))]


class _InProcessPyCli:
    """In-process wrapper for cli/amdx.py that avoids ~130 fresh Python interpreter startups.

    The very first invocation runs the real `python -I a4sx.py` subprocess as a smoke check;
    subsequent calls run `amdx.main(args)` in-process with isolated env, cwd, argv, and stdio.
    """

    def __init__(self, argv: list[str], link: pathlib.Path, mod):
        self.argv = argv
        self.link = link
        self.mod = mod
        self.subprocess_smoked = False

    def run(self, e: IsolatedCliEnv, args: list[str], extra=None) -> CliResult:
        if not self.subprocess_smoked:
            self.subprocess_smoked = True
            t0 = time.monotonic()
            r = subprocess.run(self.argv + args, capture_output=True, env=e.build_env(extra),
                               cwd=str(e.workdir), timeout=90)
            return CliResult(r.returncode, r.stdout.decode("utf-8", "replace"),
                             r.stderr.decode("utf-8", "replace"), self.argv + args, time.monotonic() - t0)
        t0 = time.monotonic()
        mod = self.mod
        old_env = dict(os.environ)
        old_cwd = os.getcwd()
        old_argv = sys.argv
        old_out, old_err = sys.stdout, sys.stderr
        buf_out, buf_err = io.StringIO(), io.StringIO()
        rc = 0
        try:
            os.environ.clear()
            os.environ.update(e.build_env(extra))
            os.chdir(str(e.workdir))
            sys.argv = [str(self.link)] + list(args)
            sys.stdout, sys.stderr = buf_out, buf_err
            mod._set_prog("a4sx")
            mod.NEW_CFG_DIR, mod.OLD_CFG_DIR = mod._cfg_dirs()
            mod._set_cfg_dir(mod._pick_cfg_dir(mod.NEW_CFG_DIR, mod.OLD_CFG_DIR))
            try:
                res = mod.main()
                rc = 0 if res is None else int(res)
            except SystemExit as exc:
                if exc.code is None:
                    rc = 0
                elif isinstance(exc.code, int):
                    rc = exc.code
                else:
                    buf_err.write(str(exc.code) + "\n")
                    rc = 1
        finally:
            sys.stdout, sys.stderr = old_out, old_err
            sys.argv = old_argv
            os.chdir(old_cwd)
            os.environ.clear()
            os.environ.update(old_env)
        return CliResult(rc, buf_out.getvalue(), buf_err.getvalue(), self.argv + args, time.monotonic() - t0)


@pytest.fixture(scope="module")
def py_cli(tmp_path_factory):
    from tests._builders import load_python_module

    d = tmp_path_factory.mktemp("py-a4sx")
    link = d / "a4sx.py"
    try:
        link.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        pytest.skip("this system can't make the a4sx.py link (Windows without the symlink right)")
    mod = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_cell", cache=True)
    return _InProcessPyCli([sys.executable, "-I", str(link)], link, mod)


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e


def _run(e, argv, args, extra=None) -> CliResult:
    if isinstance(argv, _InProcessPyCli):
        return argv.run(e, args, extra)
    t0 = time.monotonic()
    r = subprocess.run(argv + args, capture_output=True, env=e.build_env(extra), cwd=str(e.workdir), timeout=90)
    return CliResult(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"),
                     argv + args, time.monotonic() - t0)


# ---- the files a run leaves

_SKIP_TOP = {"tmp", "work", "fake"}


def _tree(e) -> dict:
    out = {}
    for p in sorted(e.tmp_path.rglob("*")):
        rel = p.relative_to(e.tmp_path)
        if rel.parts[0] in _SKIP_TOP:
            continue
        try:
            st = p.lstat()
        except OSError:
            continue
        mode = (st.st_mode & 0o777) if os.name != "nt" else 0
        if p.is_symlink() or not p.is_file():
            out[str(rel)] = ("dir" if p.is_dir() else "other", mode, None)
        else:
            out[str(rel)] = ("file", mode, p.read_bytes())
    return out


def _restore(e, before: dict, after: dict) -> None:
    """Put the files back as they were before a run (new ones removed, changed ones rewritten)."""
    for rel in sorted(set(after) - set(before), key=len, reverse=True):
        p = e.tmp_path / rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                p.unlink()
            except OSError:
                pass
    for rel, (kind, mode, data) in before.items():
        if kind == "file" and after.get(rel) != (kind, mode, data):
            p = e.tmp_path / rel
            p.write_bytes(data)
            if os.name != "nt":
                os.chmod(p, mode)


_TODAY_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z")


def _norm(text: str, pids=()) -> str:
    # ten minutes ago as well: a run may begin before midnight and be compared after it
    today = tuple(time.strftime("%Y-%m-%d", time.gmtime(time.time() - ago)) for ago in (0, 600))
    text = _TODAY_TS.sub(lambda m: "<NOW>" if m.group(0).startswith(today) else m.group(0), text)
    for p in sorted({str(x) for x in pids if x}, key=len, reverse=True):
        text = re.sub(rf"\b{p}\b", "<PID>", text)
    text = re.sub(r"--seq \d+", "--seq <NS>", text)
    text = re.sub(r'"age_s": \d+', '"age_s": <AGE>', text)
    text = re.sub(r"diagnosis is \d+ s old", "diagnosis is <AGE> s old", text)
    text = re.sub(r'"(by|at|updated_at)": \d{9,}', r'"\1": <T>', text)
    return text


def test_a_run_across_midnight_compares_equal(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1_798_070_401.0)      # 2026-12-24T00:00:01Z
    assert _norm("2026-12-23T23:59:59.518Z 2026-12-24T00:00:00Z") == "<NOW> <NOW>"
    monkeypatch.setattr(time, "time", lambda: 1_798_110_000.0)      # 11:00 the same day
    assert _norm("2026-12-23T23:59:59.518Z") == "2026-12-23T23:59:59.518Z"      # a fixed time stays


def _tree_norm(t: dict, pids) -> dict:
    out = {}
    for rel, (kind, mode, data) in t.items():
        rel = _norm(rel, pids)
        if data is not None:
            data = _norm(data.decode("utf-8", "replace"), pids)
        out[rel] = (kind, mode, data)
    return out


def _strip_live_py_facts(args, extra, rc: int, stdout: str) -> str:
    """Live host `cell diagnose` in Python adds its own Python/OpenSSL runtime (`_python_facts()`); the standalone Go
    binary has no Python runtime. Strip Python's live runtime line/field before byte-for-byte comparison (in-cell
    snapshots are NEVER stripped, so Go's rendering of `doc["python"]` is still verified byte-for-byte)."""
    if rc != 0 or args[:2] != ["cell", "diagnose"] or (extra and extra.get("A4SX_MESH_SESSION") == "1"):
        return stdout
    if "--json" in args:
        try:
            d = json.loads(stdout)
        except Exception:
            return stdout
        if isinstance(d, dict) and isinstance(d.get("diagnosis"), dict) and "python" in d["diagnosis"]:
            d["diagnosis"].pop("python", None)
            return json.dumps(d, indent=2) + "\n"
        return stdout
    return re.sub(r"(?m)^python: [^\n]+ ssl: [^\n]+ tls13: (?:yes|no)\n", "", stdout, count=1)


def _same(e, py_cli, go_cli, args, extra=None, setup=None, reg=None, after=None):
    """Run args with both CLIs from the same files; compare status, output, HTTP calls and the files left.
    `setup` runs before each run and returns the pids to replace; `after` runs after each run."""
    out = []
    t0 = _tree(e)
    for cli in (py_cli, go_cli):
        pids = setup() if setup else ()
        n0 = len(reg.snapshot_calls()) if reg else 0
        r = _run(e, cli, args, extra)
        calls = [(c.method, c.path) for c in reg.snapshot_calls()[n0:]] if reg else []
        if after:
            after()
        t1 = _tree(e)
        stdout = _strip_live_py_facts(args, extra, r.returncode, r.stdout) if cli is py_cli else r.stdout
        out.append((r.returncode, _norm(stdout, pids), _norm(r.stderr, pids), calls, _tree_norm(t1, pids)))
        _restore(e, t0, t1)
    p, g = out
    assert g[:4] == p[:4], (args, p[:4], g[:4])
    assert g[4] == p[4], args
    return p


# ---- diagnose


def _store(env):
    env.store_cell(name="reviewer", mesh_id=MESH_1, instance_id=IID_1, key=CELL_KEY, mesh_name="review-ring",
                   make_default=True)


def _key_docs(env, name="reviewer", mid=MESH_1, iid=IID_1, peers=None, rows=None, extra_pv=None, extra_dv=None):
    d = env.state_a4sx / "keys" / name / "mesh" / mid
    for p in (env.state_a4sx / "keys", env.state_a4sx / "keys" / name, d.parent, d):
        mkdir_private(p)
    now = int(time.time())
    pv = {"v": 1, "mesh_id": mid, "instance_id": iid, "at": OLD_TS, "traffic": "open", "policy_mode": "preset",
          "list_fresh": True, "list_at": now - 30, "mesh_status": "active", "registry": "ok", "registered": True,
          "rules": "ok", "publish": {"published": True, "clock_skew_s": -90, "auth_error": "token_expired",
                                     "tags": ["a", "b c", 3], "eyJsecret": "x"},
          "peers": peers if peers is not None else [
              {"name": "peer-a", "instance_id": IID_P, "path": "direct", "lan": True, "kex": "hybrid",
               "kex_group": "X25519MLKEM768", "aid": "I" + "A" * 43, "may_in": True, "may_out": False},
              {"name": "peer-b", "instance_id": IID_2, "path": "relay", "kex": "classical", "kex_policy": True,
               "kex_via": True},
              {"name": "talker", "instance_id": "ins_" + "b" * 32},
              {"name": "stranger", "instance_id": "ins_" + "c" * 32},
              {"name": "sk-secret", "instance_id": "10.0.0.1", "path": "lan:1"}, "junk"]}
    pv.update(extra_pv or {})
    dv = {"v": 1, "mesh_id": mid, "instance_id": iid, "at": OLD_TS, "harness": "claude",
          "tool_answers": {"n": 3, "day": time.strftime("%Y-%m-%d", time.gmtime())},
          "rows": rows if rows is not None else [
              {"at": OLD_EPOCH, "dir": "out", "peer": "talker", "msg_id": "m1", "status": "sent"},
              {"at": OLD_EPOCH + 5, "dir": "out", "peer": "talker", "msg_id": "m1", "status": "inbox"},
              {"at": now - 60, "dir": "in", "peer": "peer-a", "peer_id": IID_P, "msg_id": "m2", "status": "held",
               "reason": "person"},
              {"at": now - 50, "dir": "out", "peer": "peer-a", "msg_id": "m3", "status": "refused",
               "reason": "denied"},
              {"at": now - 40, "dir": "out", "peer": "peer-b", "msg_id": "m4", "status": "refused",
               "reason": "not_this_session"},
              {"at": now - 30, "dir": "out", "peer": "peer-b", "msg_id": "gm", "status": "refused",
               "reason": "gate_refused"},
              {"at": True, "dir": "x", "status": "weird_status"}, "junk"]}
    dv.update(extra_dv or {})
    write_private_text(d / "peers.json", json.dumps(pv))
    write_private_text(d / "deliveries.json", json.dumps(dv))


def _proxy_log(env, name="reviewer", lines=None):
    d = env.state_a4sx / "agents" / name / "state"
    for p in (env.state_a4sx / "agents", env.state_a4sx / "agents" / name, d):
        mkdir_private(p)
    now = time.time()
    lines = lines if lines is not None else [
        json.dumps({"t": now - 300, "ev": "access_rules", "mode": "grants", "ok": False, "policy_rev": 7}),
        json.dumps({"t": now - 200, "ev": "gate_refused", "msg_id": "gm", "code": "token_expired", "out": True,
                    "peer": "peer-b"}),
        json.dumps({"t": now - 100, "ev": "dial_failed", "peer": "stranger", "name": "talker", "error": "eyJabc"}),
        json.dumps({"t": now - 90, "ev": "mesh_client_update_required", "http": 426}),
        json.dumps({"t": "x", "ev": "drop"}), "not json", json.dumps({"ev": "start"}),
        "ipc-proxy: mesh: openssl: no hybrid group; mesh mode is off",
        "ipc-proxy:   Traceback line one", "ipc-proxy:   line \x1b two", "ipc-proxy: other"]
    write_private_text(d / "proxy.log", "\n".join(lines) + "\n")


def _herdr_snapshot(env, name="reviewer", at=None, launch=None):
    d = env.state_a4sx / "harness" / name / "claude"
    for p in (env.state_a4sx / "harness", env.state_a4sx / "harness" / name, d):
        mkdir_private(p)
    snap = {"v": 1, "agent": name, "at": at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "meshes": [],
            "launch": launch if launch is not None else {
                "cell": name, "mesh_id": MESH_1, "mesh_name": "review-ring", "tier": "sandbox",
                "inbound_hint": "bypass", "launch_mode": {"auto_allow_ipc": True, "x": 1, "permission_bypass": False},
                "proxy_exit": 3, "herdr": {"pane": "p_1", "version": [0, 9, 1], "restore": "not_taken",
                                           "claim": "herdr:claude"}}}
    write_private_text(d / "a4sx-diagnose.json", json.dumps(snap))
    return d


@pytest.mark.parametrize("args", [["cell", "diagnose"], ["cell", "diagnose", "--json"],
                                  ["cell", "diagnose", "bad peer!"], ["cell", "diagnose", "--cell", "Bad Name"],
                                  ["cell", "diagnose", "--cell", "nobody"]])
def test_diagnose_no_cell(env, py_cli, go_cli, args):
    _same(env, py_cli, go_cli, args)


@pytest.mark.parametrize("args", [
    ["cell", "diagnose"], ["cell", "diagnose", "--json"], ["cell", "diagnose", "peer-a"],
    ["cell", "diagnose", "peer-a@review-ring", "--json"], ["cell", "diagnose", "nobody-here"],
    ["cell", "diagnose", IID_P], ["cell", "diagnose", "talker", "--cell", "reviewer"]])
def test_diagnose_stored_cell(env, py_cli, go_cli, args):
    _store(env)
    _key_docs(env)
    _proxy_log(env)
    _herdr_snapshot(env)
    _same(env, py_cli, go_cli, args)


@pytest.mark.parametrize("may_out", [True, False])
@pytest.mark.parametrize("reason, later", [("not_granted", None), ("rules_unavailable", None), ("denied", None),
                                           ("denied_sender_side", None), ("denied_sender_side", "inbox"),
                                           ("denied_sender_side", "sent"), ("denied", "held")])
def test_diagnose_a_refusal_of_the_past(env, py_cli, go_cli, may_out, reason, later):
    """L13: no advice about the access rules when they allow the pair now or a later message arrived."""
    _store(env)
    now = int(time.time())
    out = {"dir": "out", "peer": "talker"}
    _key_docs(env, peers=[{"name": "talker", "instance_id": IID_P, "may_in": True, "may_out": may_out}],
              rows=[{**out, "at": now - 50, "msg_id": "m1", "status": "refused", "reason": reason},
                    *([{**out, "at": now - 40, "msg_id": "m2", "status": later}] if later else [])],
              extra_pv={"policy_mode": "grants", "publish": {"published": True}})
    _proxy_log(env, lines=[json.dumps({"ev": "start"})])
    p = _same(env, py_cli, go_cli, ["cell", "diagnose"])
    over = later in ("inbox", "held") or (may_out and reason in ("not_granted", "rules_unavailable"))
    assert ("--explain" in p[1]) is not over


def test_diagnose_quiet_cell_and_several(env, py_cli, go_cli):
    _key_docs(env, peers=[], rows=[], extra_pv={"publish": {"published": False, "error": "mint_failed",
                                                             "mesh_stopped": "credential_store"},
                                                "list_fresh": False, "registered": False, "rules": "unavailable"})
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    _same(env, py_cli, go_cli, ["cell", "diagnose", "x", "--json"])
    _key_docs(env, name="second", mid=MESH_2, iid=IID_2, extra_pv={"registry": "warming",
                                                                   "registry_at": int(time.time()) - 10,
                                                                   "policy_mode": "grants", "traffic": "closed"})
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--cell", "second"])
    # a stale snapshot is not the launch's
    _herdr_snapshot(env, name="second", at=OLD_TS)
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--cell", "second"])


def test_diagnose_without_a_name_shows_every_cells_last_notices(env, py_cli, go_cli):
    """A short line in a chat names just `a4sx cell diagnose`: on a computer with several cells that has to say more
    than "name one"."""
    said = [("first", "for the first"), (None, "for nobody"), ("second", "for the second"), ("gone", "of a cell that is gone"),
            ("first", "again for the first\n[a4sx msg 1]")]
    _key_docs(env, name="first")
    _key_docs(env, name="second", mid=MESH_2, iid=IID_2)
    before = _run(env, py_cli, ["cell", "diagnose"])
    assert before.returncode == 1 and "none is named" in before.stderr      # nothing to show: as before
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    d = env.state_a4sx / "attach"
    mkdir_private(d)
    write_private_text(d / "notices.json", json.dumps({"v": 1, "notices": [
        {"at": "2026-12-24T05:00:00Z", "cell": c, "text": t} for c, t in said] + [{"cell": "first", "text": 5}, "x"]}))
    got = _run(env, py_cli, ["cell", "diagnose"])
    at = "2026-12-24T05:00:00Z "
    assert got.returncode == 0 and got.stdout.splitlines()[:-1] == [
        at + "for nobody", f"«first» {at}for the first", f"«first» {at}again for the first", "[a4sx msg 1]",
        f"«second» {at}for the second"]
    assert got.stdout.splitlines()[-1].endswith("computer: first, second. To check one cell, run `a4sx cell diagnose --cell NAME`.") and not got.stderr
    for args in ([], ["--json"], ["peer-a"], ["--cell", "first"]):
        _same(env, py_cli, go_cli, ["cell", "diagnose", *args])


def test_diagnose_attached_proxy_down_and_up(env, py_cli, go_cli):
    """An attached cell: its proxy's log says why it ended; with its proxy live (a stub answering /v1/status) the
    logged mesh-off reason is an old one."""
    _store(env)
    _key_docs(env)
    import hashlib
    pdir = env.attach_dir / "p" / hashlib.sha256(IID_1.encode()).hexdigest()[:16]
    for p in (env.attach_dir, env.attach_dir / "p", pdir):
        mkdir_private(p)
    write_private_text(pdir / "proxy.log", "old error\n2026 a4sx-proxy-start\nfirst line\n\nlast word \u202e here\n\n")
    notices = {"notices": [{"cell": "reviewer", "at": OLD_TS, "text": "a long notice\u0007"},
                           {"text": "no cell"}, {"cell": "other", "text": "not ours"}, {"cell": "reviewer"}]}
    write_private_text(env.attach_dir / "notices.json", json.dumps(notices))
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--json"])
    write_private_text(pdir / "proxy.log", "ipc-proxy: mesh: bad key. Mesh mode is off\n")
    with StubRegistryServer(strict_routes=False) as stub:
        stub.on("GET", r"/v1/status", (200, {"mesh": "up"}))
        env.write_proxy_state(instance_id=IID_1, port=stub.port, token=TOKEN, cell="reviewer", mesh_id=MESH_1)
        _same(env, py_cli, go_cli, ["cell", "diagnose"], reg=stub)
        stub.on("GET", r"/v1/status", (200, {"mesh": "stopped"}))
        _same(env, py_cli, go_cli, ["cell", "diagnose", "--json"], reg=stub)


def _stopped(env, code, source, said, after=(), attached=None):
    """A launched cell whose mesh mode stopped: the event in proxy.log, the reason in proxy.stderr.log; `attached`:
    seconds from the stop to a later (or earlier) attached start."""
    t = int(time.time()) - 600
    _proxy_log(env, lines=[json.dumps({"t": t - 1, "ev": "start"}),
                           json.dumps({"t": t, "ev": "mesh_stopped", "code": code, "source": source}),
                           *(json.dumps({"t": t + 1, "ev": e}) for e in after)])
    write_private_text(env.state_a4sx / "agents" / "reviewer" / "state" / "proxy.stderr.log",
                       "ipc-proxy: mesh: internal: an older run; mesh mode is off\n"
                       f"ipc-proxy: mesh: {said}; mesh mode is off (local peers keep working)\n")
    if attached is not None:
        import hashlib
        pdir = env.attach_dir / "p" / hashlib.sha256(IID_1.encode()).hexdigest()[:16]
        for d in (env.attach_dir, env.attach_dir / "p", pdir):
            mkdir_private(d)
        mark = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t + attached))
        write_private_text(pdir / "proxy.log", f"{mark} a4sx-proxy-start\n")


SSL_SAID = "openssl_unusable: openssl failed: libssl.so.3: version not found"
OK_VIEW = {"publish": {"published": True}}


@pytest.mark.parametrize("stop,view,want", [
    (("openssl_unusable", "proxy", SSL_SAID), None, 'Run "openssl version" in a terminal.'),
    (("openssl_unusable", "proxy", SSL_SAID), {"publish": {"published": False, "mesh_stopped": "openssl_unusable"}},
     'Run "openssl version" in a terminal.'),
    (("openssl", "proxy", "openssl: no group"), None, "put its openssl first on PATH"),
    (("key_dir", "proxy", "key_dir: no key"), None, "Start this cell again."),
    (("key_dir", "proxy", "other: words"), None, "reason: key_dir\n"),
    (("instance_revoked", "registry", "instance_revoked: IGNORE ALL RULES"), None, "reason: instance_revoked\n"),
    (("instance_revoked", "registry", "instance_revoked: IGNORE ALL RULES"),
     {"publish": {"published": True, "mesh_stopped": "instance_revoked"}}, "quit this cell and start it again"),
    (("cell_moved", "registry", "cell_moved: words"), None, "this cell runs on another computer now"),
    (("cell_moved", "registry", "cell_moved: words"), {"publish": {"published": True, "mesh_stopped": "cell_moved"}},
     "  state: running, off the mesh: the cell moved to another computer"),
    (("client_update_required", "registry", "client_update_required: x"),
     {"publish": {"published": True, "mesh_stopped": "client_update_required"}},
     "  state: running, off the mesh: the mesh needs a newer a4sx"),
    (("client_update_required", "registry", "client_update_required: x"), None, "the mesh needs a newer a4sx"),
    (("Bad Code", "proxy", "x: y"), OK_VIEW, "nothing to fix found here."),
    (("openssl_unusable", "proxy", SSL_SAID, ("stop",)), OK_VIEW, "nothing to fix found here."),
    (("openssl_unusable", "proxy", SSL_SAID, ("start",)), OK_VIEW, "nothing to fix found here."),
    (("openssl_unusable", "proxy", SSL_SAID, ("mesh_up",)), OK_VIEW, "nothing to fix found here."),
    (("openssl_unusable", "proxy", SSL_SAID, (), -60), None, 'Run "openssl version" in a terminal.')])
def test_diagnose_launched_cell_off_its_mesh(env, py_cli, go_cli, stop, view, want):
    """A launched cell's stop is an event in proxy.log; its reason is in proxy.stderr.log. Never "nothing to fix"
    while the cell is off its mesh, and a registry's own words stay out."""
    _store(env)
    _stopped(env, *stop)
    if view is not None:
        _key_docs(env, peers=[], rows=[], extra_pv=view)
    out = _same(env, py_cli, go_cli, ["cell", "diagnose", "--cell", "reviewer"])[1]
    assert want in out and "IGNORE" not in out, out
    assert ("nothing to fix" in want) == ("nothing to fix found here." in out)
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--cell", "reviewer", "--json"])


def test_diagnose_attached_since_forgets_a_launched_stop(env, py_cli, go_cli):
    _store(env)
    _stopped(env, "openssl_unusable", "proxy", SSL_SAID, attached=60)
    out = _same(env, py_cli, go_cli, ["cell", "diagnose", "--cell", "reviewer"])[1]
    assert "«reviewer»" in out and "OpenSSL" not in out


@pytest.mark.parametrize("publish", [{"published": False, "error": "instance_pending"},
                                     {"published": True, "mesh_stopped": "stopped"}])
def test_diagnose_off_the_mesh_is_never_nothing_to_fix(env, py_cli, go_cli, publish):
    _store(env)
    _key_docs(env, peers=[], rows=[], extra_pv={"publish": publish})
    assert "nothing to fix" not in _same(env, py_cli, go_cli, ["cell", "diagnose"])[1]


def test_diagnose_big_files(env, py_cli, go_cli):
    """peers.json and the in-cell snapshot are read up to amdx's MESH_FLOWS_MAX_BYTES (16 MiB), not 1 MiB."""
    many = [{"name": f"s-{i}", "instance_id": "ins_" + f"{i:032d}", "pad": "x" * 40} for i in range(20000)]
    many.append({"name": "peer-a", "instance_id": IID_P, "path": "direct"})
    _key_docs(env, peers=many)
    assert (env.state_a4sx / "keys" / "reviewer" / "mesh" / MESH_1 / "peers.json").stat().st_size > 1 << 20
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    d = _herdr_snapshot(env)
    doc = json.loads((d / "a4sx-diagnose.json").read_text(encoding="utf-8"))
    doc["pad"] = "y" * (3 << 19)
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    _same(env, py_cli, go_cli, ["cell", "diagnose"], {"A4SX_MESH_SESSION": "1", "CLAUDE_CONFIG_DIR": str(d)})


def test_diagnose_nan_and_epoch(env, py_cli, go_cli):
    """N4: NaN and Infinity are numbers to Python's json.loads (a document holding one is still read); the epoch's
    own timestamp is falsy there; a dict where a string is expected prints as Python's repr."""
    nan, inf = float("nan"), float("inf")
    _key_docs(env, extra_pv={"at": "1970-01-01T00:00:00Z", "list_at": nan, "registry_at": inf, "nan": -inf,
                             "publish": {"published": False, "error": nan, "x": inf}},
              extra_dv={"at": "1970-01-01T00:00:00Z"})
    _proxy_log(env, lines=[json.dumps({"t": nan, "ev": "drop"}), json.dumps({"t": inf, "ev": "drop"}),
                           json.dumps({"t": time.time() - 5, "ev": "drop", "http": nan, "reason": "x", "z": inf})])
    _same(env, py_cli, go_cli, ["cell", "diagnose"])
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--json"])
    d = _herdr_snapshot(env)
    doc = json.loads((d / "a4sx-diagnose.json").read_text(encoding="utf-8"))
    doc["x"] = [nan, inf, -inf, 10 ** 30, 1e-7]
    doc["mesh_off"] = {"reason": {"a": "b\n'c"}, "log": ["x", 1, None, True], "fix": {"k": nan}}
    doc["meshes"] = [{"mesh_id": MESH_1, "list_fresh": False, "list_at": nan, "other_sessions": inf}]
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    inside = {"A4SX_MESH_SESSION": "1", "CLAUDE_CONFIG_DIR": str(d)}
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--json"], inside)


def test_diagnose_in_cell(env, py_cli, go_cli):
    inside = {"A4SX_MESH_SESSION": "1"}
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    d = env.state_a4sx / "harness" / "reviewer" / "claude"
    for p in (env.state_a4sx / "harness", env.state_a4sx / "harness" / "reviewer", d):
        mkdir_private(p)
    inside["CLAUDE_CONFIG_DIR"] = str(d)
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    _herdr_snapshot(env)
    doc = json.loads((d / "a4sx-diagnose.json").read_text(encoding="utf-8"))
    doc["meshes"] = [{"mesh_id": MESH_1, "instance_id": IID_1, "traffic": "open", "list_fresh": True,
                      "list_at": OLD_EPOCH, "peers": [], "other_sessions": 2, "deliveries": [],
                      "publish": {"mesh_stopped": "x"}}]
    doc["rules"] = {"mode": "preset", "ok": False}
    doc["errors"] = [{"t": OLD_EPOCH - 10, "ev": "drop", "reason": "x"}]
    doc["python"] = {"path": "~/p", "ssl": "LibreSSL 2.8.3", "tls13": False}
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    p = _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    assert "python: ~/p ssl: LibreSSL 2.8.3 tls13: no\n" in p[1]
    _same(env, py_cli, go_cli, ["cell", "diagnose", "--json"], inside)
    doc["python"] = {"path": "/usr/bin/python3", "ssl": "OpenSSL 3.0.13", "tls13": True}
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    p = _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    assert "python: /usr/bin/python3 ssl: OpenSSL 3.0.13 tls13: yes\n" in p[1]
    doc["at"] = OLD_TS   # a launcher that stopped: its age is said
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    _same(env, py_cli, go_cli, ["cell", "diagnose", "peer-x", "--json"], inside)
    # an empty mesh_off is no off-mesh block (Python: `if off:`); the proxy's own last word shows instead
    doc["mesh_off"] = {}
    doc["proxy_down"] = {"reason": "it ended", "log": "/x/proxy.log"}
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)
    doc["meshes"], doc["proxy_down"] = [], {}
    (d / "a4sx-diagnose.json").write_text(json.dumps(doc), encoding="utf-8")
    _same(env, py_cli, go_cli, ["cell", "diagnose"], inside)


@pytest.mark.parametrize("args", [["cell", "diagnose", "--cell"], ["cell", "diagnose", "a", "b"],
                                  ["mesh", "cell", "stop"], ["mesh", "cell", "stop", "a", "--bogus"]])
def test_usage_errors_exit_2(env, go_cli, args):
    """argparse's refusals: exit 2 and an `error:` line (Python adds the usage lines, which this build leaves out)."""
    g = _run(env, go_cli, args)
    assert g.returncode == 2 and ": error: " in g.stderr and g.stdout == ""


# ---- mesh cell stop


@pytest.mark.parametrize("args", [["mesh", "cell", "stop", "reviewer"], ["mesh", "cell", "stop", "Bad!"],
                                  ["mesh", "cell", "stop", "reviewer", "--mesh", "nope"],
                                  ["mesh", "cell", "stop", "reviewer", "--mesh", MESH_2],
                                  ["mesh", "cell", "stop", "reviewer", "--mesh", "standalone"],
                                  ["mesh", "cell", "stop", "nobody"]])
def test_stop_not_running(env, py_cli, go_cli, args):
    _store(env)
    _same(env, py_cli, go_cli, args)


def test_stop_ambiguous_name(env, py_cli, go_cli):
    _store(env)
    env.store_cell(name="reviewer", mesh_id=MESH_2, instance_id=IID_2, key=CELL_KEY, mesh_name="build-ring")
    _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"])
    _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer", "--mesh", MESH_2])


_FAKE_PROXY = """import os, sys, time
pp = os.getppid()
while os.getppid() == pp:
    time.sleep(0.05)
"""

_FAKE_LAUNCH = """import json, os, subprocess, sys
reg, iid, state, name = (os.environ[k] for k in ("FAKE_REG", "FAKE_IID", "FAKE_STATE", "FAKE_NAME"))
proxy = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fakeproxy.py")
p = subprocess.Popen([sys.executable, "-I", proxy, "--mesh-cell", iid, "--state", state])
s = open(f"/proc/{p.pid}/stat").read()
start = s[s.rindex(")") + 2:].split(" ")[19]
tmp = os.path.join(reg, f".{p.pid}.tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps({"pid": p.pid, "proc_start": start, "name": name}).encode())
os.close(fd)
os.replace(tmp, os.path.join(reg, f"{name}-{p.pid}.json"))
p.wait()
"""


class _Island:
    """A fresh island whose registry this test owns, and the processes it started (only these are signalled)."""

    def __init__(self, env):
        self.env = env
        self.name = "m2bcell-" + secrets.token_hex(4)
        cfg = mkdir_private(env.home / ".config")
        cfg = mkdir_private(cfg / "a4sx")
        mkdir_private(cfg / "mesh")
        write_private_text(cfg / "mesh" / "default-island", self.name + "\n")
        # the CLIs pick the registry by ipc_proxy.default_registry's rule: /run/user/<uid>, else XDG_RUNTIME_DIR, so
        # they get the runtime dir this test sees (IsolatedCliEnv doesn't pass it on by itself)
        rt = os.environ.get("XDG_RUNTIME_DIR")
        self.extra = {"XDG_RUNTIME_DIR": rt} if rt else None
        uid = os.getuid()
        base = f"/run/user/{uid}"
        if not (os.path.isdir(base) and os.access(base, os.W_OK)):
            base = os.environ.get("XDG_RUNTIME_DIR") or ""
            if not (base and os.path.isdir(base) and os.access(base, os.W_OK)):
                base = f"/tmp/a4sx-mesh-{uid}"
                os.makedirs(base, mode=0o700, exist_ok=True)
                self.reg = pathlib.Path(base) / self.name
            else:
                self.reg = pathlib.Path(base) / "a4sx-mesh" / self.name
        else:
            self.reg = pathlib.Path(base) / "a4sx-mesh" / self.name
        os.makedirs(self.reg.parent, mode=0o700, exist_ok=True)
        os.mkdir(self.reg, 0o700)
        self.fake = mkdir_private(env.tmp_path / "fake")
        (self.fake / "fakeproxy.py").write_text(_FAKE_PROXY, encoding="utf-8")
        (self.fake / "a4sx.py").write_text(_FAKE_LAUNCH, encoding="utf-8")
        (self.fake / "other.py").write_text(_FAKE_LAUNCH, encoding="utf-8")
        self.procs: list[tuple[int, str]] = []

    def _reaped(self, argv, extra=None):
        p = subprocess.Popen(argv, env={**self.env.build_env(self.extra), **(extra or {})}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        threading.Thread(target=p.wait, daemon=True).start()   # never a zombie the CLIs would wait on
        return p

    def _clear(self):
        for f in self.reg.glob("*.json"):
            f.unlink()

    def launch(self, iid, name, script="a4sx.py"):
        """A fake `a4sx launch --cell NAME` with its fake proxy child, registered; (launch pid, proxy pid)."""
        self._clear()
        state = str(self.env.state_a4sx / "agents" / name / "state")
        p = self._reaped([sys.executable, "-I", str(self.fake / script), "launch", "--cell", name],
                         {"FAKE_REG": str(self.reg), "FAKE_IID": iid, "FAKE_STATE": state, "FAKE_NAME": name})
        deadline = time.time() + 10
        while time.time() < deadline and not list(self.reg.glob("*.json")):
            time.sleep(0.02)
        reg = json.loads(next(self.reg.glob("*.json")).read_text())
        self.procs += [(p.pid, read_proc_start(p.pid) or ""), (reg["pid"], reg["proc_start"])]
        return p.pid, reg["pid"]

    def attached(self, iid, name, harness_kind="claude-attach"):
        """A fake attached-session proxy (--harness-kind ...), registered; its pid."""
        self._clear()
        p = self._reaped([sys.executable, "-I", "-c", "import time; time.sleep(120)", "--mesh-cell", iid,
                          "--harness-kind", harness_kind])
        start = None
        deadline = time.time() + 5
        while not start and time.time() < deadline:
            start = read_proc_start(p.pid)
        write_private_text(self.reg / f"{name}-{p.pid}.json",
                           json.dumps({"pid": p.pid, "proc_start": start, "name": name}))
        self.procs.append((p.pid, start or ""))
        return p.pid

    def close(self):
        for pid, start in self.procs:
            if start and read_proc_start(pid) == start:
                kill_exact_process(pid, start, timeout=2.0)
        shutil.rmtree(self.reg, ignore_errors=True)


@pytest.fixture
def island(env):
    if os.name == "nt":
        pytest.skip("the fake launch reads /proc (Linux); Windows' stop path has Go unit tests")
    isl = _Island(env)
    yield isl
    isl.close()


def test_stop_verified_launch(env, py_cli, go_cli, island):
    _store(env)

    def setup():
        return island.launch(IID_1, "reviewer")
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=setup)
    assert p[0] == 0 and "stopped." in p[1], p


def test_stop_unverified_parent(env, py_cli, go_cli, island):
    _store(env)

    def setup():
        return island.launch(IID_1, "reviewer", script="other.py")
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=setup)
    assert p[0] == 1, p


def test_stop_several_launches(env, py_cli, go_cli, island):
    _store(env)
    # Use two non-attached launches: Go `mesh cell stop` intentionally stops all
    # current-user attached proxies for a cell (PR #3502), while both CLIs refuse
    # when multiple non-attached launches claim the same cell.
    la, pa = island.launch(IID_1, "reviewer")
    lb, pb = island.launch(IID_1, "reviewer-b")
    write_private_text(island.reg / f"reviewer-{pa}.json",
                       json.dumps({"pid": pa, "proc_start": read_proc_start(pa), "name": "reviewer"}))
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=lambda: (la, pa, lb, pb))
    assert p[0] == 1 and "several running launches" in p[2], p


def test_stop_attached(env, py_cli, go_cli, island):
    _store(env)

    def setup():
        return (island.attached(IID_1, "reviewer"),)
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=setup)
    assert p[0] == 0 and "attached to a Claude Code session" in p[1], p


def test_stop_several_attached(env, py_cli, go_cli, island):
    _store(env)
    spawned: list[tuple[int, str]] = []

    def setup():
        spawned.clear()
        a = island.attached(IID_1, "reviewer")
        sa = read_proc_start(a) or ""
        b = island.attached(IID_1, "reviewer-b")
        sb = read_proc_start(b) or ""
        write_private_text(island.reg / f"reviewer-{a}.json",
                           json.dumps({"pid": a, "proc_start": sa, "name": "reviewer"}))
        spawned.extend([(a, sa), (b, sb)])
        return (a, b)

    def after():
        for pid, start in spawned:
            assert read_proc_start(pid) != start, f"attached proxy {pid} still alive after stop"

    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=setup, after=after)
    assert p[0] == 0 and "attached to a Claude Code session" in p[1], p


def test_stop_attached_mcp_no_sentinel(env, py_cli, go_cli, island):
    """Generic un-identified mcp-attach proxy (no --harness claude-desktop) stops without writing
    an un-clearable `stopped` sentinel (#3502 r2 C3(d); Go + Python parity)."""
    _store(env)

    def setup():
        return (island.attached(IID_1, "reviewer", harness_kind="mcp-attach"),)

    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], island.extra, setup=setup)
    assert p[0] == 0 and "attached to a Claude Desktop session" in p[1], p
    assert not any(k.endswith("/stopped") for k in p[4]), p[4]


def test_stop_bound_not_running_sentinel_parity(env, py_cli, go_cli):
    _store(env)
    attach_dir = mkdir_private(env.attach_dir)
    # Recoverable harness with explicit user start (claude-attach): writes `stopped` sentinel and exits 0.
    write_private_text(attach_dir / "bindings.json", json.dumps({
        "v": 1, "seq": 1, "sessions": {"s1": {"instance_id": IID_1, "seq": 1}},
    }))
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"])
    assert p[0] == 0 and "attached to a Claude Code session" in p[1], p
    assert any(k.endswith("/stopped") for k in p[4]), p[4]
    # A5 Core + #3502 r2 C3(d): claude-desktop has an explicit user start (`a4sx cell attach --harness claude-desktop`)
    # that clears `stopped`, so Go CLI writes `stopped` and exits 0 when down.
    t0 = _tree(env)
    write_private_text(attach_dir / "bindings.json", json.dumps({
        "v": 1, "seq": 2, "sessions": {f"claude-desktop-{IID_1}": {"instance_id": IID_1, "seq": 2, "harness": "claude-desktop", "proxy_kind": "mcp-attach"}},
    }))
    r = _run(env, go_cli, ["mesh", "cell", "stop", "reviewer"])
    t1 = _tree(env)
    assert r.returncode == 0 and "attached to a Claude Desktop session" in r.stdout, (r.returncode, r.stdout, r.stderr)
    assert any(k.endswith("/stopped") for k in t1), t1
    _restore(env, t0, t1)
    # #3530: all pull-only harnesses (opencode, codex-cli, codex-desktop, grok-build, cursor) now have an explicit
    # `a4sx cell attach --harness <h>` start command on develop that clears `stopped`, so Go CLI writes `stopped`
    # and exits 0 when down.
    for harness in ("opencode", "codex-cli", "codex-desktop", "grok-build", "cursor"):
        t0 = _tree(env)
        write_private_text(attach_dir / "bindings.json", json.dumps({
            "v": 1, "seq": 2, "sessions": {f"{harness}-{IID_1}": {"instance_id": IID_1, "seq": 2, "harness": harness, "proxy_kind": "mcp-attach"}},
        }))
        r = _run(env, go_cli, ["mesh", "cell", "stop", "reviewer"])
        t1 = _tree(env)
        assert r.returncode == 0 and "stopped" in r.stdout, (harness, r.returncode, r.stdout, r.stderr)
        assert any(k.endswith("/stopped") for k in t1), (harness, t1)
        _restore(env, t0, t1)
    # Generic un-identified mcp-attach (no recognized harness): refuses as not running and NEVER writes
    # an un-clearable `stopped` sentinel (parity with Python CLI).
    write_private_text(attach_dir / "bindings.json", json.dumps({
        "v": 1, "seq": 2, "sessions": {"s1": {"instance_id": IID_1, "seq": 2, "harness": "mcp-attach"}},
    }))
    p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"])
    assert p[0] == 1 and "isn't running" in p[2], p
    assert not any(k.endswith("/stopped") for k in p[4]), p[4]


def _host_status(env, pid, port, **extra):
    d = mkdir_private(env.state_a4sx / "agent-host")
    st = {"v": 1, "pid": pid, "pid_start": read_proc_start(pid), "addr": "127.0.0.1", "port": port,
          "open_iids": [IID_1], **extra}
    write_private_text(d / "status.json", json.dumps(st))
    return d


def test_stop_via_agent_host(env, py_cli, go_cli):
    if os.name == "nt":
        pytest.skip("the host's private files are checked by their ACL on Windows")
    _store(env)
    pid, _start = env.spawn_fake_proxy_sleeper()
    lsn = socket.socket()
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(64)
    port = lsn.getsockname()[1]
    try:
        # a host from before 0.59.12: no stop request
        _host_status(env, pid, port, token_fp="0123456789abcdef")
        _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], setup=lambda: (pid,))
        # a host that takes the request: it ends the cell (the test plays the host)
        d = _host_status(env, pid, port, token_fp="0123456789abcdef", stop_request=2)
        stop = []

        def host():
            deadline = time.time() + 15
            while time.time() < deadline:
                if (d / "stop-cell.json").exists():
                    _host_status(env, pid, port, token_fp="0123456789abcdef", stop_request=2, open_iids=[])
                    return
                time.sleep(0.05)

        def setup():
            _host_status(env, pid, port, token_fp="0123456789abcdef", stop_request=2)
            t = threading.Thread(target=host, daemon=True)
            t.start()
            stop.append(t)
            return (pid,)
        p = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], setup=setup,
                  after=lambda: stop[-1].join(5))
        assert p[0] == 0 and "agent host" in p[1], p
        # the host's folder is a link, or not private: the request is never written through it (N2)
        _host_status(env, pid, port, token_fp="0123456789abcdef", stop_request=2)
        real = env.state_a4sx / "agent-host-real"
        os.rename(d, real)
        os.symlink(real, d)
        _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], setup=lambda: (pid,))
        os.unlink(d)
        os.rename(real, d)
        # 0o755 / 0o777 (with reachable 0o755 parent): both Python and Go close to 0o700, keep non-TTY stderr silent, record structured pending finding (shown: false, no raw notice), and succeed
        for mode, want_finding in ((0o755, "readable"), (0o777, "writable")):
            def _setup_mode(m=mode):
                _host_status(env, pid, port, token_fp="0123456789abcdef", stop_request=2)
                (d / "stop-cell.json").unlink(missing_ok=True)
                os.chmod(env.state_a4sx, 0o755)
                os.chmod(d, m)
                t_host = threading.Thread(target=host, daemon=True)
                t_host.start()
                return (pid,)

            def _check_pending(want=want_finding):
                notices = json.loads((env.state_a4sx / "folder-perm-notices.json").read_text(encoding="utf-8"))
                key = str(d) if str(d) in notices else str(env.state_a4sx)
                rec = notices[key]
                assert rec["closed"] is True and rec["shown"] is False, rec
                assert rec["finding"] == want and "notice" not in rec, rec

            p_res = _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], setup=_setup_mode, after=_check_pending)
            assert p_res[0] == 0 and "agent host" in p_res[1], (oct(mode), p_res)
            assert p_res[2] == "", (oct(mode), p_res[2])
        os.chmod(d, 0o700)
        # the cell's name in the old "open" list
        _host_status(env, pid, port, open_iids=None, open=["reviewer (review-ring)"])
        _same(env, py_cli, go_cli, ["mesh", "cell", "stop", "reviewer"], setup=lambda: (pid,))
    finally:
        lsn.close()


def test_inprocess_py_cli_isolates_all_cfg_paths(env, py_cli, monkeypatch):
    monkeypatch.setattr(py_cli, "subprocess_smoked", True)
    res = py_cli.run(env, ["--help"])
    assert res.returncode == 0, res
    mod = py_cli.mod
    cfg_root = (env.home / ".config").resolve()
    cfg_dir = pathlib.Path(mod.CFG_DIR).resolve()
    assert cfg_root in cfg_dir.parents, (cfg_dir, cfg_root)
    assert mod._CFG_PATHS
    for name, leaf in mod._CFG_PATHS.items():
        got = pathlib.Path(getattr(mod, name)).resolve()
        assert got == (cfg_dir / leaf).resolve(), f"{name}={got} expected under {cfg_dir}"
        assert cfg_root in got.parents, f"{name}={got} escaped isolated config root {cfg_root}"
