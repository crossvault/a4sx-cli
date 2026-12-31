"""A deployed cell's run (cli/amdx.py _deploy_run_driver with the real stream driver) on the fake Claude Code: used by
tests/test_cli_deploy_conversation.py in the test's own process, and as a process of its own that the test kills:
  python _deploy_conversation_runner.py CELL_DIR FAKE_DIR   (each stdin line is one turn)
Nothing real: no sign-in, no task, no event log, no mesh."""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests" / "fake_claude_stream.py"


def stand_ins(amdx, put):
    """`put(name, value)` sets one of amdx's names (monkeypatch.setattr, or setattr in the process of its own)."""
    put("_deploy_auth", lambda *a: {"ANTHROPIC_BASE_URL": "http://127.0.0.1:9", "ANTHROPIC_AUTH_TOKEN": "stand-in"})
    put("_deploy_mcp", lambda *a: None)
    put("_deploy_cell_bash", lambda *a: None)
    put("_deploy_event_log", lambda *a: None)
    put("_deploy_report_state", lambda *a: False)
    put("_deploy_recorded_popen", lambda d: lambda argv, **kw: subprocess.Popen(
        [sys.executable, str(FAKE), *argv[1:]], **kw))


def run(amdx, d, on_driver):
    cell = json.loads((pathlib.Path(d) / amdx.DEPLOY_CELL_FILE).read_text(encoding="utf-8"))
    return amdx._deploy_run_driver(str(d), cell, lambda exe, cd, **kw: amdx.claude_stream_run(
        "claude.exe", cd, on_driver=on_driver, **kw))


def main():
    import threading
    sys.path.insert(0, str(ROOT))
    from tests._builders import load_python_module
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_conversation_runner")
    stand_ins(amdx, lambda n, v: setattr(amdx, n, v))
    os.environ["FAKE_CLAUDE_DIR"] = sys.argv[2]

    def feed(drv):
        def read():
            for line in sys.stdin:
                drv.submit_turn(line.strip())
        threading.Thread(target=read, daemon=True).start()
    sys.exit(run(amdx, sys.argv[1], feed))


if __name__ == "__main__":
    main()
