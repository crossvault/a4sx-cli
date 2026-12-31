"""Test-only: run `a4sx agent-host`'s _AhpHost on 127.0.0.1 with the fake cell launch (tests/ahp_fake_cell.py) and
fake stored cells, for the interop test with the official AHP client. The test hands it a throwaway connection token
as the first line on stdin (the runner never prints it); the runner prints only {"port": N} and serves until stdin
closes."""
import importlib.util
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("amdx_ahp_runner", ROOT / "cli" / "amdx.py")
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_test", "mesh_name": "testmesh", "dup": False},
         {"name": "refuse-one", "instance_id": "ins_refuseone", "mesh_id": "msh_test", "mesh_name": "testmesh",
          "dup": False}]


class _TestToken(amdx._AgentHostTokenMemory):
    def __init__(self, tok):
        self._tok = tok


amdx._agent_host_plain_argv = lambda cell, opts: [   # phase 4: a plain session
    sys.executable, str(FAKE), "launch", "--", *amdx.AHP_CLAUDE_ARGS]
amdx._agent_host_launch_argv = lambda cell, fd, opts: [
    sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd), "--",
    *amdx.AHP_CLAUDE_ARGS]
host = amdx._AhpHost(_TestToken(sys.stdin.readline().strip()), {}, os.getcwd(),
                     lambda t: print(t, file=sys.stderr), cells=lambda: [dict(c) for c in CELLS], start_timeout=10)
_addr, port = host.listen("127.0.0.1", 0)
print(json.dumps({"port": port}), flush=True)
sys.stdin.read()
host.stop()
