"""Tests for cli/ipc_proxy.py, more repairs of 1.1.1: first quarter."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_ipc():
    spec = importlib.util.spec_from_file_location("ipc_proxy_gr_r2_1", ROOT / "cli" / "ipc_proxy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ipc = _load_ipc()


def test_guard_isolation_resolves_symlinked_claude_dir(tmp_path, monkeypatch):
    """When ~/.claude is itself a symlink, guard_isolation must refuse its resolved target."""
    home = tmp_path / "home"
    home.mkdir()
    real_claude = tmp_path / "real-claude"
    real_claude.mkdir()
    (home / ".claude").symlink_to(real_claude)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)

    aid = "I" + "a" * 43
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ipc.OVERLAY_MARKER).write_text(aid, encoding="utf-8")
    rt = tmp_path / "rt"
    rt.mkdir()
    (rt / ipc.HRUN_MARKER).write_text("1", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        ipc.guard_isolation(str(cfg), str(rt), str(real_claude), aid)
    assert exc.value.code == ipc.EXIT_GUARD


def test_registry_lock_name_passes_pf_o_binary(tmp_path, monkeypatch):
    """Registry.lock_name must pass PF_O_BINARY so Windows does not write CRLF into name-*.lock."""
    seen = []
    real_open = os.open
    sentinel = 1 << 30
    monkeypatch.setattr(ipc, "PF_O_BINARY", sentinel)

    def spy_open(path, flags, mode=0o777):
        seen.append(flags)
        return real_open(path, flags & ~sentinel, mode)

    monkeypatch.setattr(os, "open", spy_open)

    class _Proxy:
        id = "p-0123456789"
        agent = "alice"
        island = "isl-test"

    reg = ipc.Registry(_Proxy(), str(tmp_path), str(tmp_path))
    reg.lock_name()
    try:
        assert seen and (seen[0] & sentinel)
    finally:
        os.close(reg.name_lock)


@pytest.mark.parametrize("bad_exp", ["", False, [], {}])
def test_kept_messages_msg_rejects_falsy_non_none_exp(bad_exp):
    """KeptMessages._msg must reject falsy non-None exp values instead of coercing them to 0."""
    m = {
        "msg_id": "m1",
        "peer": "ins_" + "a" * 32,
        "person": "mbr_1",
        "own": True,
        "from": "bob",
        "body": "hi",
        "exp": bad_exp,
        "at": 100.0,
        "tries": 0,
        "state": "waiting",
        "info": {},
        "repeat": False,
        "goes": 0,
        "said": False,
        "backs": 0,
        "helds": 0,
        "other": False,
        "rest": 0,
        "later": False,
    }
    with pytest.raises(ValueError, match="time"):
        ipc.KeptMessages._msg(m)


def test_hold_peer_refusal_fails_closed_past_256_ancestor_hops(monkeypatch):
    """Descendants deeper than 256 hops (or ppid cycles) must return 'unverified', never allow."""
    harness = 200
    table = {1: (0, 1, 0), harness: (1, 100, 34816)}
    parent = harness
    for p in range(1000, 1260):
        table[p] = (parent, p, 34900)
        parent = p
    leaf = parent  # 260 hops below harness

    def fake_stat(pid):
        ppid, sid, tty = table[pid]
        return ["S", str(ppid), str(sid), str(sid), str(tty)] + ["0"] * 20

    monkeypatch.setattr(ipc, "proc_stat", fake_stat)
    monkeypatch.setattr(ipc, "_proc_environ_has", lambda pid, markers: False)
    assert ipc.hold_peer_refusal(leaf, 1000, {harness}, own_uid=1000) == "unverified"

    # A ppid cycle must also fail closed.
    cycle = {1: (0, 1, 0), harness: (1, 100, 34816), 500: (501, 500, 34900), 501: (500, 500, 34900)}
    monkeypatch.setattr(ipc, "proc_stat", lambda pid: ["S", str(cycle[pid][0]), str(cycle[pid][1]), str(cycle[pid][1]), str(cycle[pid][2])] + ["0"] * 20)
    assert ipc.hold_peer_refusal(500, 1000, {harness}, own_uid=1000) == "unverified"


def test_update_hook_rate_limited_cli_does_not_cancel_pending(tmp_path, monkeypatch):
    """A rate-limited non-exempt cli update request must not cancel an active cell-local pending request."""
    rt = tmp_path / "rt"
    rt.mkdir(mode=0o700)
    state = tmp_path / "st"
    state.mkdir(mode=0o700)
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)

    class _Proxy:
        mesh = type("M", (), {"tier": "reduced"})()

        def event(self, *a, **k):
            pass

    hook = ipc.UpdateHook(_Proxy(), str(rt / ipc.SU_HOOK_SOCK), str(state))
    try:
        hook._parent = os.getpid
        ipc.su_write_json(str(state / ipc.SU_LAUNCHER_FILE), {"v": 1, "pid": os.getpid(), "version": "1.0.0"})
        now = int(time.time())
        for i in range(ipc.SU_NOOP_PER_REQUESTER):
            ipc.su_audit_append(
                str(state),
                {"t": now, "req_id": f"u-old-{i}", "source": "cli", "target": "latest", "state": "accepted", "exempt": False},
            )
        pending_doc = {
            "v": 1,
            "req_id": "u-local-1",
            "source": "cell-local",
            "target": "latest",
            "from_version": "1.0.0",
            "state": "accepted",
            "t": now,
            "exempt": False,
        }
        pend_path = state / ipc.SU_PENDING_FILE
        ipc.su_write_json(str(pend_path), pending_doc)

        req_line = json.dumps({"v": 1, "op": "update", "target": "latest"}).encode()
        ans = hook.request(req_line, "cli")
        assert ans == {"ok": False, "err": "rate_limited"}
        got = json.loads(pend_path.read_text(encoding="utf-8"))
        assert got["req_id"] == "u-local-1" and got["source"] == "cell-local"
    finally:
        hook.stop()


def test_human_cell_rejects_float_integers():
    """hc_frame_suite, level_of, check_attestation, and check_presence_reg must reject float values."""
    with pytest.raises(ipc.HcRefused, match="shape"):
        ipc.hc_frame_suite({"v": 1.0})
    with pytest.raises(ipc.HcRefused, match="shape"):
        ipc.hc_frame_suite({"v": 2.0, "suite": ipc.HC_PQ1})

    with pytest.raises(ipc.HcRefused, match="presence_level"):
        ipc.HumanCellCrypto.level_of({
            "caps": ["decide"],
            "keystore": "webcrypto",
            "presence": {"level": 1.0, "authenticator": "phone", "kind": "browser", "uv": True},
        })

    hc = object.__new__(ipc.HumanCellCrypto)
    with pytest.raises(ipc.HcRefused, match="attestation_format"):
        hc.check_attestation(
            {"fmt": "packed", "x5c": ["AA"], "alg": -7.0},
            {"kind": "browser"},
            b"\x00" * 32,
            "ins_" + "a" * 32,
            {},
            1000,
            "example.com",
        )

    with pytest.raises(ipc.HcRefused, match="presence_registration"):
        hc.check_presence_reg(
            {
                "caps": ["decide"],
                "keystore": "webcrypto",
                "presence": {
                    "level": 1,
                    "authenticator": "phone",
                    "kind": "browser",
                    "uv": True,
                    "alg": -7.0,
                    "pk": "AA",
                    "cred_id": "AA",
                },
            },
            ipc.HC_PQ1,
            "ins_" + "a" * 32,
            "example.com",
            {},
            1000,
            attest=False,
        )
