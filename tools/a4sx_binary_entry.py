"""The a4sx binary's entry point (tools/build_binary.py freezes this file; it is never run as a script).

One executable, two programs: `a4sx __ipc-proxy ARGS...` runs cli/ipc_proxy.py's own `__main__` with ARGS (the
proxy, its zygote and its mirrors start the binary this way: cli/amdx.py _ipc_proxy_argv, ipc_proxy.self_argv), and
anything else runs cli/amdx.py's `__main__`. sys.argv[0] stays the binary's path, so `a4sx` names itself as the
command the person typed. The proxy start never loads amdx (it starts faster that way).
"""
import runpy
import sys

SELF_IPC_PROXY_CMD = "__ipc-proxy"   # cli/amdx.py SELF_IPC_PROXY_CMD, cli/ipc_proxy.py SELF_IPC_PROXY_CMD


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == SELF_IPC_PROXY_CMD:
        del sys.argv[1]
        runpy.run_module("ipc_proxy", run_name="__main__")
    else:
        runpy.run_module("amdx", run_name="__main__")


if __name__ == "__main__":
    main()
