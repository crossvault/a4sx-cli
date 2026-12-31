#!/usr/bin/env python3
"""Set IPC_PROXY_SHA in cli/amdx.py to the sha256 of cli/ipc_proxy.py ("" when the file is absent).

Run after every change to cli/ipc_proxy.py (tests/test_cli_ipc_sibling.py fails until you do), and
bump amdx.py's __version__ in the same commit so `a4sx update` pulls the new pin.
  python3 tools/stamp_ipc_proxy_sha.py          # rewrite in place, print the new value
  python3 tools/stamp_ipc_proxy_sha.py --check  # exit 1 if the pin is stale
"""
import argparse, hashlib, importlib.util, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli" / "amdx.py"
SIB = ROOT / "cli" / "ipc_proxy.py"


def pin_rx() -> "re.Pattern[str]":
    """The CLI's own IPC_PROXY_PIN_RX, so this tool and `a4sx update` can never disagree on the pin line."""
    spec = importlib.util.spec_from_file_location("_a4sx_cli_for_stamp", CLI)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return re.compile(mod.IPC_PROXY_PIN_RX, re.M)


RX = pin_rx()


def want(sib: pathlib.Path = SIB) -> str:
    return hashlib.sha256(sib.read_bytes()).hexdigest() if sib.is_file() else ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check or update IPC_PROXY_SHA pin in cli/amdx.py.")
    ap.add_argument("--repo", type=pathlib.Path, default=None,
                    help="Target repository root to inspect (default: script's parent repo)")
    ap.add_argument("--check", action="store_true", help="Exit 1 if the pin is stale")
    args = ap.parse_args(argv)

    target_root = args.repo.resolve() if args.repo is not None else ROOT
    cli_path = target_root / "cli" / "amdx.py"
    sib_path = target_root / "cli" / "ipc_proxy.py"
    if not cli_path.is_file():
        print(f"cli/amdx.py not found: {cli_path}", file=sys.stderr)
        return 2

    text = cli_path.read_text("utf-8")
    m = RX.search(text)
    if not m:
        print("IPC_PROXY_SHA line not found in cli/amdx.py", file=sys.stderr)
        return 2
    w = want(sib_path)
    if args.check:
        if m.group(1) != w:
            print(f"stale: IPC_PROXY_SHA={m.group(1)!r}, cli/ipc_proxy.py={w!r}", file=sys.stderr)
            return 1
        return 0
    if m.group(1) != w:
        # in the raw bytes: read_text and write_text would change the file's line ends
        raw = cli_path.read_bytes()
        at = re.search(rb"^" + re.escape(m.group(0).encode()) + rb"(?=\r?$)", raw, re.M).start() + m.start(1) - m.start()
        cli_path.write_bytes(raw[:at] + w.encode() + raw[at + len(m.group(1)):])
    print(w or "(none)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
