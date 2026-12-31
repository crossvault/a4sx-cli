"""The conftest docker guard: under pytest no test reaches the docker daemon, by
socket or by the `docker` CLI, unless it is marked real_docker and the run opted in (PYTEST_REAL_DOCKER=1).

None of these tests talks to a daemon: every connect is refused before the real connect() runs (the new
paths target a fake listener registered as DOCKER_HOST), and the CLI is only ever invoked as
`docker --version`, which reads no socket even if the guard were missing."""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap

import pytest


def _guard():
    for m in list(sys.modules.values()):
        if hasattr(m, "_docker_check") and hasattr(m, "DOCKER_SHIM") and hasattr(m, "DockerSocketBlocked"):
            return m
    raise AssertionError("the conftest docker guard is not loaded")


G = _guard()


def _refused_unix(path, connect_ex=False):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with pytest.raises(G.DockerSocketBlocked):
            (s.connect_ex if connect_ex else s.connect)(path)
    finally:
        s.close()
    hits = G._new_docker_refusals()                   # drain, so teardown does not fail this test
    assert hits and hits[-1].startswith("unix:"), hits


@pytest.mark.parametrize("path", ["/var/run/docker.sock", "/run/docker.sock", b"/var/run/docker.sock",
                                  "/run/user/1000/docker.sock", "/var/run/../run/docker.sock"])
def test_default_and_rootless_socket_paths_are_refused(path):
    _refused_unix(path)


def test_connect_ex_is_refused_too():
    _refused_unix("/var/run/docker.sock", connect_ex=True)


def test_a_symlink_to_the_socket_is_refused(tmp_path):
    link = tmp_path / "sneaky"
    link.symlink_to("/var/run/docker.sock")
    _refused_unix(str(link))


def test_xdg_runtime_dir_socket_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    _refused_unix(str(tmp_path / "docker.sock"))


def test_docker_host_unix_path_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix://%s" % (tmp_path / "custom-daemon.sock"))
    _refused_unix(str(tmp_path / "custom-daemon.sock"))


@pytest.mark.parametrize("docker_host,address", [("tcp://127.0.0.1:23750", ("127.0.0.1", 23750)),
                                                 ("tcp://localhost:23751", ("127.0.0.1", 23751)),
                                                 ("tcp://127.0.0.1", ("127.0.0.1", 2375))])
def test_docker_host_tcp_endpoint_is_refused(monkeypatch, docker_host, address):
    monkeypatch.setenv("DOCKER_HOST", docker_host)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(G.DockerSocketBlocked):
            s.connect(address)
    finally:
        s.close()
    assert G._new_docker_refusals()[-1].startswith("tcp:")


def test_other_unix_sockets_still_work(monkeypatch):
    """A fake daemon a test starts itself, even one named docker.sock, is not the real daemon."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    d = tempfile.mkdtemp(prefix="dg-")                # short path: AF_UNIX paths are capped at ~107 bytes
    monkeypatch.setenv("XDG_RUNTIME_DIR", os.path.join(d, "elsewhere"))
    path = os.path.join(d, "docker.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(path)
        srv.listen(1)
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        c.close()
    finally:
        srv.close()
        os.unlink(path)
        os.rmdir(d)
    assert G._new_docker_refusals() == []


def test_docker_cli_is_the_refusing_shim():
    assert shutil.which("docker") == G.DOCKER_SHIM
    r = subprocess.run(["docker", "--version"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 125 and "refused under pytest" in r.stderr, (r.returncode, r.stderr)
    assert G._new_docker_refusals() == ["docker --version (CLI)"]


def test_the_shim_never_execs_itself():
    assert G.REAL_DOCKER_BIN != G.DOCKER_SHIM
    assert not os.path.basename(os.path.dirname(G.REAL_DOCKER_BIN)).startswith(G.DOCKER_SHIM_PREFIX)


@pytest.mark.parametrize("value,on", [("1", True), ("true", True), ("TRUE", True), ("Yes", True),
                                      ("", False), ("0", False), ("false", False), ("no", False),
                                      ("/some/dir:/other", False)])
def test_opt_in_switches(value, on):
    assert not G.real_docker_opted_in({})
    assert not G.real_docker_opted_in({"PYTEST_REAL_DOCKER": "0"})
    assert G.real_docker_opted_in({"PYTEST_REAL_DOCKER": "1"})
    assert G.real_docker_opted_in({"SOME_REPO_OPT_IN": value}, legacy=("SOME_REPO_OPT_IN",)) is on
    for legacy in G.LEGACY_REAL_DOCKER_OPT_INS:      # the repo's own opt-in (fleet-router: FLEET_ROUTER_DOCKER_TESTS)
        assert G.real_docker_opted_in({legacy: value}) is on


def test_unmarked_tests_never_get_docker():
    assert G._DOCKER_ALLOWED[0] is False and os.environ["PYTEST_REAL_DOCKER_ALLOWED"] == "0"


@pytest.fixture(scope="module")
def _module_scoped_grant():
    """Set up first by the marked test below: a module-scoped fixture of a marked test gets docker too."""
    return G._DOCKER_ALLOWED[0]


@pytest.mark.real_docker
def test_marked_test_runs_only_when_opted_in_and_then_gets_docker(_module_scoped_grant):
    assert G.REAL_DOCKER_OPTED_IN                     # never reached without the opt-in: it is skipped
    assert G._DOCKER_ALLOWED[0] is True and os.environ["PYTEST_REAL_DOCKER_ALLOWED"] == "1"
    assert _module_scoped_grant is True


def test_marked_tests_are_skipped_by_default(request):
    item = next(i for i in request.session.items
                if i.name == "test_marked_test_runs_only_when_opted_in_and_then_gets_docker")
    skipped = any(m.name == "skip" for m in item.iter_markers())
    assert skipped is (not G.REAL_DOCKER_OPTED_IN)


# ---------------------------------------------------------------- review round 2 (#447)
@pytest.fixture
def fake_daemon(monkeypatch):
    """A listening AF_UNIX socket registered as DOCKER_HOST: if the guard ever failed, a connect lands
    here, never on a real daemon."""
    d = tempfile.mkdtemp(prefix="dgd-")
    path = os.path.join(d, "fake-daemon.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(4)
    monkeypatch.setenv("DOCKER_HOST", "unix://" + path)
    try:
        yield d, path
    finally:
        srv.close()
        for p in os.listdir(d):
            os.unlink(os.path.join(d, p))
        os.rmdir(d)


def test_a_hard_link_to_the_socket_is_refused(fake_daemon):
    d, path = fake_daemon
    link = os.path.join(d, "innocent-name")
    os.link(path, link)
    _refused_unix(link)


def test_uvloop_unix_connection_is_refused(fake_daemon):
    uvloop = pytest.importorskip("uvloop")
    import asyncio
    _, path = fake_daemon

    async def go():
        await asyncio.open_unix_connection(path)
    loop = uvloop.new_event_loop()
    try:
        with pytest.raises(G.DockerSocketBlocked):
            loop.run_until_complete(go())
    finally:
        loop.close()
    assert "uvloop" in G._new_docker_refusals()[-1]


def _real_docker():
    if not G.REAL_DOCKER_INODES:
        pytest.skip("no docker binary on this host")
    for name in ("docker", "docker-compose"):
        for d in ("/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"):
            p = os.path.join(d, name)
            if G.is_real_docker_binary(p):
                return p
    pytest.skip("no docker binary in the usual dirs")


@pytest.mark.parametrize("spawn", [
    lambda real: subprocess.run(["docker", "--version"], env={"HOME": "/nonexistent"}, capture_output=True),
    lambda real: subprocess.run([real, "--version"], capture_output=True),
    lambda real: subprocess.run("%s --version" % real, shell=True, capture_output=True),
    lambda real: subprocess.run("docker --version", shell=True, env={"HOME": "/x"}, capture_output=True),
    lambda real: subprocess.run(["sh", "-c", "true"], executable=real, capture_output=True),
    lambda real: os.system("%s --version >/dev/null" % real),
    lambda real: os.spawnv(os.P_WAIT, real, [real, "--version"]),
    lambda real: os.spawnvpe(os.P_WAIT, "docker", ["docker", "--version"], {"PATH": os.path.dirname(real)}),
    lambda real: os.posix_spawn(real, [real, "--version"], {}),
], ids=["popen-env-without-PATH", "popen-absolute", "shell-absolute", "shell-env-without-PATH",
        "popen-executable", "os.system", "os.spawnv", "os.spawnvpe", "os.posix_spawn"])
def test_spawning_the_real_docker_binary_is_refused_whatever_the_path(spawn):
    real = _real_docker()
    with pytest.raises(G.DockerSocketBlocked):
        spawn(real)
    assert G._new_docker_refusals()[-1].startswith("exec:")


def test_a_test_fake_named_docker_still_runs(tmp_path):
    (tmp_path / "docker").write_text(textwrap.dedent("""\
        #!/bin/sh
        echo FAKE-DOCKER "$@"
        """))
    (tmp_path / "docker").chmod(0o755)
    r = subprocess.run(["docker", "ps"], env={"PATH": str(tmp_path)}, capture_output=True, text=True)
    assert r.stdout.strip() == "FAKE-DOCKER ps"
    assert G._new_docker_refusals() == []


# ---------------------------------------------------------------- review round 3 (#447)
# A command that sets the child's PATH itself is refused by name, whatever `docker` resolves to here, so
# these need no docker binary on the host. If the guard ever failed, the command is `docker --version`.
@pytest.mark.parametrize("spawn", [
    lambda: os.system("PATH=/usr/bin docker --version >/dev/null 2>&1"),
    lambda: subprocess.run("PATH=/usr/bin docker --version", shell=True, capture_output=True),
    lambda: subprocess.run("FOO=1 PATH=/usr/bin:/bin /usr/bin/env docker --version", shell=True,
                           capture_output=True),
    lambda: subprocess.run("env -i docker --version", shell=True, capture_output=True),
    lambda: subprocess.run("env -i PATH=/usr/bin docker-compose version", shell=True, capture_output=True),
    lambda: subprocess.run("true && env -u PATH -- docker --version", shell=True, capture_output=True),
    lambda: subprocess.run("export PATH=/usr/bin; docker --version", shell=True, capture_output=True),
    lambda: os.popen("PATH=/usr/bin docker --version").close(),
    lambda: subprocess.run(["env", "-i", "docker", "--version"], capture_output=True),
    lambda: subprocess.run(["/usr/bin/env", "PATH=/usr/bin", "docker", "--version"], capture_output=True),
    lambda: subprocess.run(["env", "-S", "PATH=/usr/bin docker --version"], capture_output=True),
    lambda: subprocess.run(["sh", "-c", "PATH=/usr/bin docker --version"], capture_output=True),
    lambda: subprocess.run(["sh", "-c", "env -i docker --version"], capture_output=True),
    lambda: os.spawnvp(os.P_WAIT, "env", ["env", "-i", "docker", "--version"]),
], ids=["os.system-inline-PATH", "shell-inline-PATH", "shell-assignments-then-env", "shell-env-i",
        "shell-env-i-compose", "shell-env-unset-PATH", "shell-export-PATH", "os.popen-inline-PATH",
        "argv-env-i", "argv-env-PATH", "argv-env-S", "argv-sh-c-inline-PATH", "argv-sh-c-env-i",
        "os.spawnvp-env-i"])
def test_a_command_that_sets_its_own_path_cannot_run_docker(spawn):
    with pytest.raises(G.DockerSocketBlocked):
        spawn()
    assert G._new_docker_refusals()[-1].startswith("exec:")


@pytest.mark.parametrize("cmd", ["env -i true", "PATH=/usr/bin true", "echo docker", "MY_PATH=x true",
                                 ["env", "-i", "true"], ["env", "echo", "docker"]])
def test_prefixes_without_a_docker_command_still_run(cmd):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True)
    assert r.returncode == 0
    assert G._new_docker_refusals() == []


_MODULE_UNDER_TEST = '''
import json, os, sys
import pytest

G = next(m for m in list(sys.modules.values())
         if hasattr(m, "_docker_check") and hasattr(m, "DOCKER_SHIM") and hasattr(m, "DockerSocketBlocked"))


def log(what):
    with open(os.environ["GRANT_LOG"], "a") as f:
        f.write(json.dumps([what, G._DOCKER_ALLOWED[0], os.environ["PYTEST_REAL_DOCKER_ALLOWED"]]) + "\\n")


@pytest.fixture(scope="module")
def used_by_marked():
    yield
    log("module fixture the marked test used: teardown")


@pytest.fixture(scope="module")
def used_by_unmarked_only():
    yield
    log("module fixture only the unmarked test used: teardown")


@pytest.fixture
def unmarked_own():
    yield
    log("unmarked test's own fixture: teardown")


@pytest.mark.real_docker
def test_marked(used_by_marked):
    log("marked: call")


def test_unmarked_last(used_by_unmarked_only, unmarked_own):
    log("unmarked: call")
'''


def test_an_unmarked_test_in_a_marked_module_never_inherits_the_grant(tmp_path):
    """With the opt-in on, the module-end teardown after an unmarked last test grants docker only to the
    fixtures the marked test used. Runs the guard alone in a child pytest; no daemon is touched."""
    src = open(G.__file__).read()
    start = src.index("# Never drive the real docker daemon")
    end = src.index("# --- end of the docker guard ---")
    (tmp_path / "conftest.py").write_text(src[start:end])
    (tmp_path / "test_marked_module.py").write_text(_MODULE_UNDER_TEST)
    log = tmp_path / "grant.log"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "FLEET_ROUTER_DOCKER"))}
    env.update(PYTEST_REAL_DOCKER="1", GRANT_LOG=str(log))
    repo = os.path.dirname(os.path.dirname(os.path.abspath(G.__file__)))    # the copied part imports from `tests`
    env["PYTHONPATH"] = os.pathsep.join(p for p in (repo, env.get("PYTHONPATH")) if p)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist",
                        "-p", "no:randomly", "--rootdir", str(tmp_path), str(tmp_path)],
                       cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    import json
    seen = {what: (allowed, shim) for what, allowed, shim in map(json.loads, log.read_text().splitlines())}
    assert seen == {
        "marked: call": (True, "1"),
        "unmarked: call": (False, "0"),
        "unmarked test's own fixture: teardown": (False, "0"),
        "module fixture only the unmarked test used: teardown": (False, "0"),
        "module fixture the marked test used: teardown": (True, "1"),
    }, seen
