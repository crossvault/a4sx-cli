"""C01 CLI surface (local): the identity, the argument errors and guard refusals `a4sx launch` and a person see, word
for word, from every implementation. Conformance plan §3 C01; spec.md A §1 (process interface: exit 0 / 2 config /
3 guard, one `ipc-proxy: ...` line on stderr).

Every expected line here is what cli/ipc_proxy.py writes; a second implementation must write the same."""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from . import _impl
from ._proc import HRUN_MARKER, OVERLAY_MARKER, proxy_env


def _run(impl, tmp, *args, timeout=30):
    return subprocess.run(_impl.proxy_cmd(impl) + list(args), capture_output=True, text=True, timeout=timeout,
                          env=proxy_env(tmp / "userrun"))


def _identity(impl, tmp, name="alice", island="isl"):
    r = _run(impl, tmp, "identity", "--agent", name, "--island", island, "--state", str(tmp / "a" / "state"))
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout), r.stderr


def test_identity_is_minted_once_and_read_back_unchanged(impl, short_tmp):
    first, err = _identity(impl, short_tmp)
    assert set(first) == {"aid", "name", "island", "proxy_id", "short_id"}
    assert first["name"] == "alice" and first["island"] == "isl"
    assert first["aid"].startswith("I") and len(first["aid"]) == 44
    assert first["proxy_id"] == "p-" + first["aid"][1:11] and first["short_id"] == first["aid"][1:9]
    assert err.startswith("ipc-proxy: minted a new identity for alice: " + first["aid"])
    again, err2 = _identity(impl, short_tmp)
    assert again == first and err2 == ""
    doc = json.loads((short_tmp / "a" / "identity.json").read_text())
    assert doc["aid"] == first["aid"] and doc["v"] == 1 and doc["inception"]["v"] == "a4sx-icp-0"


def test_an_identity_from_either_implementation_is_the_same_agent(impls, short_tmp):
    made, _ = _identity(impls[0], short_tmp)
    read, err = _identity(impls[1], short_tmp)
    assert read == made and err == ""


def test_identity_of_another_island_is_a_config_error(impl, short_tmp):
    _identity(impl, short_tmp)
    r = _run(impl, short_tmp, "identity", "--agent", "alice", "--island", "other", "--state",
             str(short_tmp / "a" / "state"))
    assert r.returncode == 2
    assert r.stderr == "ipc-proxy: agent 'alice' belongs to island 'isl', not 'other'\n"


@pytest.mark.parametrize("args,line", [
    (["identity", "--agent", "Bad Name", "--island", "isl"],
     "That agent or island name isn't valid. Use up to 48 lowercase letters, numbers, dots, underscores, or hyphens, then run the command again."),
    (["identity", "--island", "isl"], "the following arguments are required: --agent"),
    (["run"], "run needs --agent, --island, --harness-pid, --config-dir, --runtime-dir"),
    (["run", "--bogus", "1"], "unrecognized arguments: --bogus 1"),
    (["run", "--harness-pid", "x"], "argument --harness-pid: invalid int value: 'x'"),
    (["run", "--agent"], "argument --agent: expected one argument"),
    (["--stdio"], "--stdio needs --link-peer NAME"),
])
def test_argument_errors_exit_2_with_one_line(impl, short_tmp, args, line):
    r = _run(impl, short_tmp, *args)
    assert r.returncode == 2, r.stderr
    assert r.stderr == f"ipc-proxy: {line}\n"


def test_an_unknown_command_prints_the_usage(impl, short_tmp):
    r = _run(impl, short_tmp, "frobnicate")
    assert r.returncode == 2
    assert r.stderr.startswith("ipc-proxy: a4sx ipc-proxy (stdlib only;") and "Exit codes: 0 normal" in r.stderr


def _conf(tmp, **over):
    """A --config start that gets as far as the guard (an identity, its overlay marker and the runtime marker)."""
    ident, _ = _identity_at(tmp)
    for d in ("cfg", "run", "state"):
        (tmp / d).mkdir(exist_ok=True)
    (tmp / "cfg" / OVERLAY_MARKER).write_text(ident["aid"])
    (tmp / "run" / HRUN_MARKER).write_text("")
    c = {"agent": "alice", "state_dir": str(tmp / "state"), "config_dir": str(tmp / "cfg"),
         "runtime_dir": str(tmp / "run"), "harness_pid": os.getpid(), "proxy_id": "p-alice", "links": [],
         "link_listen": str(tmp / "l.sock"), **over}
    p = tmp / "conf.json"
    p.write_text(json.dumps(c))
    return p


def _identity_at(tmp):
    """The --config identity lives in the state dir itself (identity.json next to proxy.log)."""
    (tmp / "state").mkdir(exist_ok=True)
    path = tmp / "state" / "identity.json"
    if not path.exists():
        aid = "I" + "A" * 43
        path.write_text(json.dumps({"v": 1, "aid": aid, "name": "alice", "island": None}))
    return json.loads(path.read_text()), ""


def test_config_must_be_an_object(impl, short_tmp):
    p = short_tmp / "conf.json"
    p.write_text("[1, 2]")
    r = _run(impl, short_tmp, "run", "--config", str(p))
    assert r.returncode == 2 and r.stderr == "ipc-proxy: --config must hold a JSON object\n"


def test_a_config_dir_without_the_overlay_marker_is_refused_exit_3(impl, short_tmp):
    p = _conf(short_tmp)
    (short_tmp / "cfg" / OVERLAY_MARKER).unlink()
    r = _run(impl, short_tmp, "run", "--config", str(p))
    cfg = os.path.realpath(short_tmp / "cfg")
    assert r.returncode == 3
    assert r.stderr == (f"ipc-proxy: refusing to start: {cfg} has no {OVERLAY_MARKER} marker "
                        "(not an a4sx harness overlay)\n")
    assert not (short_tmp / "state" / "proxy.log").exists()        # nothing is written before the guard


def test_a_runtime_dir_without_its_marker_is_refused_exit_3(impl, short_tmp):
    p = _conf(short_tmp)
    (short_tmp / "run" / HRUN_MARKER).unlink()
    r = _run(impl, short_tmp, "run", "--config", str(p))
    rt = os.path.realpath(short_tmp / "run")
    assert r.returncode == 3
    assert r.stderr == f"ipc-proxy: refusing to start: {rt} has no {HRUN_MARKER} marker (not an a4sx harness runtime dir)\n"


@pytest.mark.parametrize("tt,line", [
    ({"rcpt_wiat_s": 1}, "--config: test_timing.rcpt_wiat_s is not a known key (delivery_skew_s, delivery_ttl_min_s, "
                         "host_hold_ttl_s, rcpt_keep_s, rcpt_settle_s, rcpt_wait_s)"),
    ({"rcpt_wait_s": 500}, "--config: test_timing.rcpt_wait_s takes a number from 0 to 120.0"),
    ({"delivery_ttl_min_s": 0}, "--config: test_timing.delivery_ttl_min_s takes a number from 1 to 30"),
    ({"rcpt_wait_s": True}, "--config: test_timing.rcpt_wait_s takes a number from 0 to 120.0"),
    ([1], "--config: test_timing must be an object"),
])
def test_test_timing_only_shortens_and_a_typo_is_an_error(impl, short_tmp, tt, line):
    p = _conf(short_tmp, test_timing=tt)
    r = _run(impl, short_tmp, "run", "--config", str(p))
    assert r.returncode == 2 and r.stderr == f"ipc-proxy: {line}\n"


@pytest.mark.parametrize("rate,line", [
    ({"burst": 0}, "rate.burst: a whole number from 1 to 1000"),
    ({"per_min": 60001}, "rate.per_min: a whole number from 1 to 60000"),
    ({"speed": 1}, "rate: only burst, per_min, total_burst, total_per_min may be set"),
])
def test_rate_bounds_are_config_errors(impl, short_tmp, rate, line):
    p = _conf(short_tmp, rate=rate)
    r = _run(impl, short_tmp, "run", "--config", str(p))
    assert r.returncode == 2 and r.stderr == f"ipc-proxy: {line}\n"


def test_a_bad_inbound_hint_is_refused_before_anything_starts(impl, short_tmp):
    p = _conf(short_tmp)
    r = _run(impl, short_tmp, "run", "--config", str(p), "--mesh-inbound-hint", "maybe")
    assert r.returncode == 2
    assert r.stderr == "ipc-proxy: --mesh-inbound-hint takes accept|hold|bypass|prompting (the a4sx launcher writes it)\n"


@pytest.mark.parametrize("case", ["cfg_in_claude", "cfg_links_into_claude", "state_holds_claude", "rt_is_default",
                                  "live_cc_socks"])
def test_the_isolation_guard_refuses_the_users_real_dirs_exit_3(impl, short_tmp, case):
    """guard_isolation (spec.md A §1): never the user's real ~/.claude, never their default runtime dir, never a
    cc-socks that resolves to a live Claude Code socket dir; refused before anything is written."""
    home = short_tmp / "home"
    (home / ".claude").mkdir(parents=True)
    userrun = short_tmp / "userrun"
    over = {}
    if case == "cfg_in_claude":
        over["config_dir"] = str(home / ".claude" / "x")
    elif case == "cfg_links_into_claude":
        (short_tmp / "lnk").symlink_to(home / ".claude")
        over["config_dir"] = str(short_tmp / "lnk")
    elif case == "state_holds_claude":
        over["state_dir"] = str(home)
    elif case == "rt_is_default":
        over["runtime_dir"] = str(userrun)
    p = _conf(short_tmp, **over)
    if case == "live_cc_socks":
        (short_tmp / "run" / "cc-socks").symlink_to("/tmp/cc-socks")
    env = proxy_env(userrun)
    env["HOME"] = str(home)
    r = subprocess.run(_impl.proxy_cmd(impl) + ["run", "--config", str(p)], capture_output=True, text=True,
                       timeout=30, env=env)
    real = os.path.realpath(home / ".claude")
    want = {
        "cfg_in_claude": f"{os.path.realpath(home / '.claude' / 'x')} is or contains {real} (the user's real Claude Code dir)",
        "cfg_links_into_claude": f"{real} is or contains {real} (the user's real Claude Code dir)",
        "state_holds_claude": f"{os.path.realpath(home)} is or contains {real} (the user's real Claude Code dir)",
        "rt_is_default": f"{os.path.realpath(userrun)} is the user's default runtime dir; give the harness its own",
        "live_cc_socks": f"{os.path.realpath(short_tmp / 'run')}/cc-socks resolves to a live Claude Code socket dir",
    }[case]
    assert r.returncode == 3, r.stderr
    assert r.stderr == f"ipc-proxy: refusing to start: {want}\n"
