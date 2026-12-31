"""Owner-only 1-click session-to-cell conversion (`a4sx cell attach --target-pid` / `--target-session`, 0.59.195).

Covers:
All 4 approved refusal copies (inside harness incl. A4SX_CELL, not live/same-user/real-exe/session mismatch,
  could not find Claude settings folder, already attached or launched by `a4sx launch`)
All 8 approved texts-195-2 copies (flag validation, session resolution, B2 server too old, XDG_STATE_HOME)
- B1 real kernel executable verification (incl. real Linux subprocess `exec -a claude sleep` probe, no mocks)
- B2 refusal when server < 0.12.28, discovery missing, or 400 bad_field target
- M1 live OS `proc_start` (btime + ticks / FILETIME) and Linux `/proc/<pid>/cwd` (ignores forged session JSON fields)
- M2 Linux `XDG_STATE_HOME` state folder verification
- M3 TOCTOU re-verification UNDER `_CcaLock` immediately before writing `bindings.json` + mutant killers (M6b/d/e/f, M9)
- L1 required `pid` in session file, L2 no fallback on unreadable `/proc/<pid>/environ`, L3 UserPromptSubmit context
- Accurate `--json` reporting of `plugin_loaded` and `inbound_host_state` (`held_by_host` / `refused_by_host` / None)
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import types
import unicodedata

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell  # noqa: F401
from tests.test_cli_mesh_cell_claim import CLM, SECRET, USER_CODE, KEY, _approved, _claim_server  # noqa: F401

ME = os.getpid()
TARGET_PID = 42424
TARGET_START = "10000"
TARGET_SID = "sess-target-001"
WIN_FILETIME = "134420223786174237"
LINUX_BTIME = 1766175200


def _ns(**kw):
    base = dict(mesh=None, agent_as=None, join=None, json=True, cca_poll=False, config=None,
                target_pid=None, target_session=None)
    base.update(kw)
    return types.SimpleNamespace(**base)


def _run_attach(capsys, **kw):
    rc = amdx.cmd_cell_attach(_ns(**kw))
    out, err = capsys.readouterr()
    doc = json.loads(out) if kw.get("json", True) and out.strip() else None
    return rc, doc, out, err


def _write_session_rec(cfg_dir: pathlib.Path, pid: int, rec: dict) -> pathlib.Path:
    sdir = cfg_dir / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    p = sdir / f"{pid}.json"
    p.write_text(json.dumps(rec), encoding="utf-8")
    return p


def _claim_posts(reg) -> list:
    return [c for c in reg.calls if c.method == "POST" and c.path == "/meshes/cells/claim"]


def _attach_dir(reg) -> pathlib.Path:
    return reg.home / "state" / "a4sx" / "attach"


def _set_discovery_version(reg, version: str | None) -> None:
    if version is None:
        reg.on("GET", r"^/\.well-known/a4sx\.json$", (404, {"error": {"code": "not_found"}}))
    else:
        reg.on("GET", r"^/\.well-known/a4sx\.json$",
               (200, {"protocol": {"version": version, "status": "draft"}}))


@pytest.fixture
def target_env(host, monkeypatch, tmp_path):  # noqa: F811
    """Clean external-terminal environment with a mocked live Claude Code target process."""
    for k in (*amdx.MESH_HARNESS_ENV, "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda cfg=None: [])
    monkeypatch.setattr(amdx, "_cca_target_linux_btime", lambda: LINUX_BTIME)

    target_cfg = host.home / "target-claude-cfg"
    target_cwd = host.home / "projects" / "demo"
    target_cwd.mkdir(parents=True, exist_ok=True)
    fake_claude_bin = host.home / ".local" / "bin" / "claude"
    fake_claude_bin.parent.mkdir(parents=True, exist_ok=True)
    fake_claude_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    _write_session_rec(target_cfg, TARGET_PID, {
        "pid": TARGET_PID,
        "procStart": TARGET_START,
        "sessionId": TARGET_SID,
        "cwd": str(target_cwd),
        "startedAt": 946684800000,  # forged year-2000 timestamp; must be ignored in favor of live proc_start
    })

    procs = {
        TARGET_PID: {"argv": [str(fake_claude_bin), "--model", "opus"], "ppid": 1,
                     "start": TARGET_START, "mine": True},
        ME: {"argv": ["python3"], "ppid": 1, "start": "111", "mine": True},
    }
    exes = {
        TARGET_PID: str(fake_claude_bin),
        ME: "/usr/bin/python3",
    }
    cwds = {
        TARGET_PID: str(target_cwd),
    }
    env_map = {
        (TARGET_PID, "CLAUDE_CONFIG_DIR"): (True, str(target_cfg)),
        (TARGET_PID, "XDG_STATE_HOME"): (True, str(host.home / "state")),
    }
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: procs.get(pid))
    monkeypatch.setattr(amdx, "_cca_target_proc_exe", lambda pid: exes.get(pid))
    monkeypatch.setattr(amdx, "_cca_target_proc_cwd", lambda pid: cwds.get(pid))
    monkeypatch.setattr(amdx, "_cca_target_proc_environ",
                        lambda pid, key: env_map.get((pid, key), (False, None)))

    spawned: list = []

    def spawn(argv, stdin_bytes=None, log_path=None, handles=(), env=None):
        spawned.append(types.SimpleNamespace(argv=list(argv), stdin=stdin_bytes, log=log_path))
        return ME

    monkeypatch.setattr(amdx, "_cca_spawn_detached", spawn)
    started: list = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(dict(e)) or {"pid": 5555})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    _claim_server(host, (200, {"status": "pending"}))
    _set_discovery_version(host, "0.12.28")

    return types.SimpleNamespace(reg=host, procs=procs, exes=exes, cwds=cwds, env_map=env_map,
                                 target_cfg=target_cfg, target_cwd=target_cwd,
                                 spawned=spawned, started=started)


# ---- 1. Stamped refusal (1): inside a harness (including A4SX_CELL) -------------------------------------------------
@pytest.mark.parametrize("env_var", (*amdx.MESH_HARNESS_ENV, "A4SX_CELL"))
@pytest.mark.parametrize("flags", [{"target_pid": TARGET_PID}, {"target_session": TARGET_SID}])
def test_refuses_inside_harness_with_exact_copy(target_env, monkeypatch, capsys, env_var, flags):
    monkeypatch.setenv(env_var, "1")
    rc, doc, _, _ = _run_attach(capsys, **flags)
    assert rc == 1
    assert doc["state"] == "failed"
    assert doc["say"] == [
        "--target-pid only works from a terminal outside any agent session. "
        "Run it there, or drop --target-pid to attach this session."
    ]
    assert _claim_posts(target_env.reg) == []


# ---- 2. Flag validation & --target-session resolution ----------------------------------------
@pytest.mark.parametrize("bad_pid", [0, -5, 4294967296, "0", "-1", "abc", "4294967296", True])
def test_refuses_invalid_target_pid(target_env, capsys, bad_pid):
    rc, doc, _, _ = _run_attach(capsys, target_pid=bad_pid)
    assert rc == 1 and doc["state"] == "failed"
    assert doc["say"] == ["--target-pid takes a whole number from 1 to 4294967295. Nothing was changed."]
    assert _claim_posts(target_env.reg) == []


def test_refuses_invalid_target_session(target_env, capsys):
    rc, doc, _, _ = _run_attach(capsys, target_session="../escape")
    assert rc == 1 and doc["state"] == "failed"
    assert doc["say"] == ["--target-session ../escape is not a valid session id. Nothing was changed."]
    assert _claim_posts(target_env.reg) == []


def test_target_session_without_pid_not_found_refuses(target_env, capsys):
    rc, doc, _, _ = _run_attach(capsys, target_session="sess-nonexistent")
    assert rc == 1 and doc["state"] == "failed"
    assert doc["say"] == ["No live Claude Code session with id sess-nonexistent is running as your user. Nothing was changed."]
    assert _claim_posts(target_env.reg) == []


def test_target_session_without_pid_unique_resolves(target_env, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(target_env.target_cfg))
    rc, doc, _, _ = _run_attach(capsys, target_session=TARGET_SID, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"
    assert doc["session_id"] == TARGET_SID
    assert _claim_posts(target_env.reg)[0].body["target"]["pid"] == TARGET_PID
    assert "&" not in doc["verification_url"]   # only the link that a chat shows about itself says so


def test_target_session_without_pid_ambiguous_refuses(target_env, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(target_env.target_cfg))
    pid2 = TARGET_PID + 1
    _write_session_rec(target_env.target_cfg, pid2, {
        "pid": pid2, "procStart": "999999", "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd),
    })
    target_env.procs[pid2] = {"argv": ["claude"], "ppid": 1, "start": "999999", "mine": True}
    target_env.exes[pid2] = target_env.exes[TARGET_PID]
    target_env.env_map[(pid2, "CLAUDE_CONFIG_DIR")] = (True, str(target_env.target_cfg))
    target_env.env_map[(pid2, "XDG_STATE_HOME")] = (True, str(target_env.reg.home / "state"))
    rc, doc, _, _ = _run_attach(capsys, target_session=TARGET_SID)
    assert rc == 1 and doc["state"] == "failed"
    assert doc["say"] == [f"Multiple live Claude Code sessions match --target-session {TARGET_SID}; pass --target-pid as well. Nothing was changed."]
    assert _claim_posts(target_env.reg) == []


# ---- 3. Stamped refusal (2) + B1 real executable check + L1 required pid --------------------------------------------
def test_refuses_dead_pid_with_exact_copy(target_env, capsys):
    del target_env.procs[TARGET_PID]
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


def test_refuses_other_user_pid_with_exact_copy(target_env, capsys):
    target_env.procs[TARGET_PID]["mine"] = False
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


def test_refuses_non_claude_exe_even_with_spoofed_argv(target_env, capsys):
    target_env.procs[TARGET_PID]["argv"] = ["claude", "300"]
    target_env.exes[TARGET_PID] = "/usr/bin/sleep"
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


def test_js_runtime_exe_verification_rules(target_env, monkeypatch, tmp_path):
    # Valid native binary under fixed install root (~/.local/bin/claude)
    assert amdx._cca_target_exe_is_claude(target_env.exes[TARGET_PID], ["claude"]) is True
    assert amdx._cca_target_exe_is_claude(target_env.exes[TARGET_PID] + " (deleted)", ["claude"]) is True

    # Bypass 1: binary renamed `claude` outside fixed install roots (~/spoof/claude) -> REFUSED
    spoof_native = target_env.reg.home / "spoof" / "claude"
    spoof_native.parent.mkdir(parents=True, exist_ok=True)
    spoof_native.write_text("#!/bin/sh\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(spoof_native), ["claude"]) is False

    # Bypass 5 (delta 3): fake node binary inside user home (~/spoof/fakeprefix/bin/node) with planted
    # package.json + cli.js under its own prefix -> REFUSED because runtime is NOT under fixed system roots!
    fake_prefix = target_env.reg.home / "spoof" / "fakeprefix"
    fake_node = fake_prefix / "bin" / "node"
    fake_node.parent.mkdir(parents=True, exist_ok=True)
    fake_node.write_text("#!/bin/sh\n", encoding="utf-8")
    planted_pkg = fake_prefix / "lib" / "node_modules" / "@anthropic-ai" / "claude-code"
    planted_pkg.mkdir(parents=True, exist_ok=True)
    (planted_pkg / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code"}), encoding="utf-8")
    planted_cli = planted_pkg / "cli.js"
    planted_cli.write_text("// planted\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(fake_node), ["node", str(planted_cli)]) is False

    # Simulated system node binary inside fixed Linux system root
    node_bin = tmp_path / "usr" / "bin" / "node"
    node_bin.parent.mkdir(parents=True, exist_ok=True)
    node_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "_cca_target_linux_runtime_roots", lambda: [str(tmp_path / "usr" / "bin")])

    # Valid JS runtime script under fixed install root (~/.claude/local/node_modules/@anthropic-ai/claude-code/cli.js)
    good_pkg = target_env.reg.home / ".claude" / "local" / "node_modules" / "@anthropic-ai" / "claude-code"
    good_pkg.mkdir(parents=True, exist_ok=True)
    (good_pkg / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code"}), encoding="utf-8")
    good_cli = good_pkg / "cli.js"
    good_cli.write_text("// claude\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(good_cli)]) is True
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", "--no-warnings", str(good_cli)]) is True

    # JS runtime targets MUST be refused on Windows and macOS (native signed binary only)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(good_cli)]) is False
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(good_cli)]) is False
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)

    # Bypass 2: `node ~/spoof/evil.js @anthropic-ai/claude-code` -> REFUSED (first non-option arg is evil.js)
    evil_js = target_env.reg.home / "spoof" / "evil.js"
    evil_js.write_text("console.log(1)\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(evil_js), "@anthropic-ai/claude-code"]) is False

    # Bypass 3a / Survivor mutant killer (JS install-root check): valid package.json OUTSIDE fixed roots -> REFUSED
    fake_pkg = target_env.reg.home / "spoof" / "fake" / "node_modules" / "@anthropic-ai" / "claude-code"
    fake_pkg.mkdir(parents=True, exist_ok=True)
    (fake_pkg / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code"}), encoding="utf-8")
    fake_cli = fake_pkg / "cli.js"
    fake_cli.write_text("// fake\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(fake_cli)]) is False

    # Bypass 3b: file inside fixed root but wrong package.json name -> REFUSED
    bad_pkg = target_env.reg.home / ".claude" / "local" / "node_modules" / "evil-pkg"
    bad_pkg.mkdir(parents=True, exist_ok=True)
    (bad_pkg / "package.json").write_text(json.dumps({"name": "evil-pkg"}), encoding="utf-8")
    bad_cli = bad_pkg / "cli.js"
    bad_cli.write_text("// bad\n", encoding="utf-8")
    assert amdx._cca_target_exe_is_claude(str(node_bin), ["node", str(bad_cli)]) is False

    # Bypass 4: forbidden JS runtime flags & nonexistent file
    for bad_argv in (
        ["node", "-e", "setInterval(()=>{},9999)", str(good_cli)],
        ["node", "--eval=1", str(good_cli)],
        ["node", "-p", "1", str(good_cli)],
        ["node", "-r", str(evil_js), str(good_cli)],
        ["node", "--import", str(evil_js), str(good_cli)],
        ["node", "--import=" + str(evil_js), str(good_cli)],
        ["node", "--loader", str(evil_js), str(good_cli)],
        ["node", "--experimental-loader", str(evil_js), str(good_cli)],
        ["node", "--preload", str(evil_js), str(good_cli)],
        ["node", "-c", str(good_cli)],
        ["node", "-i", str(good_cli)],
        ["node", "--"],
        ["node", str(good_pkg / "does-not-exist.js")],
    ):
        assert amdx._cca_target_exe_is_claude(str(node_bin), bad_argv) is False, f"should refuse {bad_argv}"

    # Signature check failure on Windows/macOS refuses native binary
    monkeypatch.setattr(amdx, "_cca_target_verify_signature", lambda _p: False)
    assert amdx._cca_target_exe_is_claude(target_env.exes[TARGET_PID], ["claude"]) is False
    assert amdx._cca_target_exe_is_claude(None, ["claude"]) is False


def test_signature_verification_uses_absolute_paths_and_strict_signer_pins(monkeypatch):
    import subprocess as _sp

    calls: list = []
    call_timeouts: list = []
    real_subject = (
        'CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, '
        'C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, '
        'OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US'
    )

    def fake_run(cmd, *, env=None, timeout=15.0, wait_delay=None):
        calls.append(cmd)
        call_timeouts.append(timeout)
        return (0, json.dumps({"status": "Valid", "subject": real_subject}))

    monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", fake_run)

    # macOS: must use absolute /usr/bin/codesign with verified Team ID Q6L2SF6YDW designated requirement
    assert "Q6L2SF6YDW" in amdx.CELL_ATTACH_TARGET_MAC_CODESIGN_REQ
    assert "Q6L2SF6Y3L" not in amdx.CELL_ATTACH_TARGET_MAC_CODESIGN_REQ
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    assert amdx._cca_target_verify_signature("/usr/local/bin/claude") is True
    assert calls[-1] == [
        "/usr/bin/codesign", "--verify", "--strict",
        f"-R={amdx.CELL_ATTACH_TARGET_MAC_CODESIGN_REQ}", "--", "/usr/local/bin/claude",
    ]
    assert call_timeouts[-1] == 5
    # Non-zero exit from codesign must fail closed
    monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", lambda cmd, **kw: (1, ""))
    assert amdx._cca_target_verify_signature("/usr/local/bin/claude") is False
    monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", fake_run)

    # Windows: must use absolute powershell.exe path with timeout=15 and accept exact real Anthropic, PBC EV subject
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert amdx._cca_target_verify_signature(r"C:\Users\a\.local\bin\claude.exe") is True
    assert call_timeouts[-1] == 15
    assert calls[-1][0].replace("\\", "/").lower().endswith("/system32/windowspowershell/v1.0/powershell.exe")
    assert os.path.isabs(calls[-1][0]) or calls[-1][0].startswith("C:\\")

    # Timeout/error (None) on Windows signature check must fail closed
    monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", lambda cmd, **kw: None)
    assert amdx._cca_target_verify_signature(r"C:\Users\a\.local\bin\claude.exe") is False
    monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", fake_run)

    # Full Windows _cca_target_verify_signature negative cases (Status != Valid, wrong subject, duplicate O RDNs)
    for bad_payload in (
        {"status": "NotSigned", "subject": real_subject},
        {"status": "HashMismatch", "subject": real_subject},
        {"status": "Valid", "subject": "CN=NotAnthropicEvil, O=Evil Corp, C=US"},
        {"status": "Valid", "subject": real_subject + ', O="Evil Corp"'},
    ):
        monkeypatch.setattr(amdx, "_cca_target_run_sig_cmd", lambda cmd, _p=bad_payload, **kw: (0, json.dumps(_p)))
        assert amdx._cca_target_verify_signature(r"C:\Users\a\.local\bin\claude.exe") is False, f"should reject {bad_payload}"

    # Verify Python X.500 EV RDN parser accepts real subject (and ignores S/L/CN changes) while rejecting near-misses
    assert amdx._cca_target_win_subject_is_anthropic(real_subject) is True
    # S, L, CN are NOT pinned: changing them still passes when the 5 EV RDNs match
    alt_cn_loc = (
        'CN="Anthropic CLI", O="Anthropic, PBC", L=New York, S=NY, '
        'C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US'
    )
    assert amdx._cca_target_win_subject_is_anthropic(alt_cn_loc) is True
    # Near-misses: wrong SERIALNUMBER, wrong jurisdiction state/country, C=GB, duplicate O, trailing text after quote, Evil CN only
    for bad_subj in (
        'CN="Evil Signer"',
        'CN=NotAnthropicEvil, O=Evil Corp, C=US',
        real_subject.replace("SERIALNUMBER=4860621", "SERIALNUMBER=9999999"),
        real_subject.replace("OID.1.3.6.1.4.1.311.60.2.1.2=Delaware", "OID.1.3.6.1.4.1.311.60.2.1.2=Texas"),
        real_subject.replace("OID.1.3.6.1.4.1.311.60.2.1.3=US", "OID.1.3.6.1.4.1.311.60.2.1.3=CA"),
        real_subject.replace("C=US", "C=GB"),
        real_subject + ', O="Evil Corp"',
        real_subject.replace('O="Anthropic, PBC"', 'O="Anthropic, PBC"x'),
        'O="Anthropic, PBC", C=US, SERIALNUMBER=4860621',  # missing EV jurisdiction OIDs
    ):
        assert amdx._cca_target_win_subject_is_anthropic(bad_subj) is False, f"should reject {bad_subj}"

    # Exhaustive 10-case loop over all 5 pinned EV fields: drop each individually + duplicate each individually
    pinned_parts = [
        'O="Anthropic, PBC"',
        'C=US',
        'SERIALNUMBER=4860621',
        'OID.1.3.6.1.4.1.311.60.2.1.2=Delaware',
        'OID.1.3.6.1.4.1.311.60.2.1.3=US',
    ]
    assert amdx._cca_target_win_subject_is_anthropic(", ".join(pinned_parts)) is True
    for i, part in enumerate(pinned_parts):
        dropped = ", ".join(p for j, p in enumerate(pinned_parts) if j != i)
        assert amdx._cca_target_win_subject_is_anthropic(dropped) is False, f"must reject missing {part}"
        duplicated = ", ".join(pinned_parts + [part])
        assert amdx._cca_target_win_subject_is_anthropic(duplicated) is False, f"must reject duplicate {part}"

    # Explicit parser-level fail-closed tests for missing '=' and empty key tokens (13d)
    for bad_syntax in (
        'O="Anthropic, PBC", GARBAGE, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US',
        "GARBAGE",
        'O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US, TRAILING_NO_EQ',
        '=foo, O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US',
        'O="Anthropic, PBC", =bar, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US',
        ", =, ",
        "   =val",
    ):
        assert amdx._cca_target_parse_x500_rdns(bad_syntax) is None, f"parser must reject {bad_syntax!r}"
        assert amdx._cca_target_win_subject_is_anthropic(bad_syntax) is False, f"matcher must reject {bad_syntax!r}"


def test_sig_cmd_wait_delay_bounds_inherited_pipe_grandchild(tmp_path):
    """13c / P2: _cca_target_run_sig_cmd kills the whole process group/job on timeout so a grandchild
    cannot survive or hold stdout/stderr pipes open."""
    import signal
    import time

    assert amdx._CCA_SIG_CMD_WAIT_DELAY == 2.0
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import pathlib, subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], close_fds=False); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid)); "
        "time.sleep(15)"
    )
    t0 = time.monotonic()
    try:
        res = amdx._cca_target_run_sig_cmd([sys.executable, "-c", child_code], timeout=0.4, wait_delay=0.5)
        elapsed = time.monotonic() - t0
        assert res is None
        assert elapsed < 3.0, f"_cca_target_run_sig_cmd hung on inherited-pipe grandchild ({elapsed:.2f}s)"
        # Verify the grandchild was actually terminated by the process group / Windows Job Object
        if pid_file.exists():
            gc_pid = int(pid_file.read_text().strip())
            deadline = time.monotonic() + 3.0
            alive = True
            while True:
                alive = True
                try:
                    os.kill(gc_pid, 0)
                except OSError:
                    alive = False
                if alive and sys.platform.startswith("linux"):
                    # A terminated child awaiting reap by init/subreaper shows state 'Z' in /proc/<pid>/stat
                    try:
                        stat_txt = pathlib.Path(f"/proc/{gc_pid}/stat").read_text()
                        state = stat_txt.rsplit(")", 1)[-1].split()[0]
                        if state == "Z":
                            alive = False
                    except (OSError, IndexError):
                        alive = False
                if not alive or time.monotonic() >= deadline:
                    break
                time.sleep(0.01)
            assert not alive, f"grandchild pid {gc_pid} survived timeout kill"
    finally:
        if pid_file.exists():
            try:
                gc_pid = int(pid_file.read_text().strip())
                os.kill(gc_pid, signal.SIGTERM)
            except (OSError, ValueError):
                pass


def test_sig_cmd_invalid_utf8_fails_closed():
    """P1: invalid UTF-8 bytes on stdout must return None (fail closed), never raise UnicodeDecodeError."""
    code = "import sys; sys.stdout.buffer.write(b'\\xff\\xfe{\"status\":\"Valid\"}')"
    res = amdx._cca_target_run_sig_cmd([sys.executable, "-c", code], timeout=5.0)
    assert res is None


def test_sig_cmd_child_exits_while_grandchild_holds_pipe_fails_closed(tmp_path):
    """P3: if the direct child exits with rc=0 while a grandchild keeps stdout open, _cca_target_run_sig_cmd
    must fail closed after wait_delay (NOT wait the full 15s timeout and NOT accept partial output)."""
    import signal
    import time

    pid_file = tmp_path / "grandchild_p3.pid"
    child_code = (
        "import pathlib, subprocess, sys; "
        "sys.stdout.write('{\"status\":\"Valid\"}'); sys.stdout.flush(); "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], close_fds=False); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid))"
    )
    t0 = time.monotonic()
    try:
        res = amdx._cca_target_run_sig_cmd([sys.executable, "-c", child_code], timeout=15.0, wait_delay=0.5)
        elapsed = time.monotonic() - t0
        assert res is None, f"must fail closed when grandchild holds pipe open, got {res!r}"
        assert elapsed < 3.0, f"waited too long ({elapsed:.2f}s) instead of wait_delay=0.5s"
    finally:
        if pid_file.exists():
            try:
                gc_pid = int(pid_file.read_text().strip())
                os.kill(gc_pid, signal.SIGTERM)
            except (OSError, ValueError):
                pass


def test_refuses_non_claude_harness_with_target_flags(target_env, monkeypatch, capsys):
    """N2 & 13a: shared --harness vocabulary with --target-pid/--target-session."""
    want = "--target-pid and --target-session only work with Claude Code sessions. Nothing was changed."
    for h_val in ("agy-attach", "agy", " AGY-ATTACH "):
        for flags in ({"target_pid": TARGET_PID}, {"target_session": TARGET_SID}):
            rc, doc, _, _ = _run_attach(capsys, harness=h_val, **flags)
            assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want]
    # Also via CLI argparse
    monkeypatch.setattr(sys, "argv", ["a4sx", "cell", "attach", "--harness", "agy-attach",
                                      "--target-pid", str(TARGET_PID), "--json"])
    assert amdx.main() == 1
    out, _ = capsys.readouterr()
    assert json.loads(out)["say"] == [want]

    # Unknown harness fails closed with stamped CELL_ATTACH_TEXT_BAD_HARNESS (matching Go TextAgyBadHarness)
    want_bad = "not attached: --harness takes claude-attach or agy-attach. Nothing was changed."
    for flags in ({"target_pid": TARGET_PID}, {}):
        rc, doc, _, _ = _run_attach(capsys, harness="bogus", **flags)
        assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want_bad]

    # Shared fixture table (also loaded by Go attachcmd tests so Python & Go never drift)
    fix_path = pathlib.Path(__file__).resolve().parent / "fixtures" / "attach_harness_aliases.json"
    fix_cases = json.loads(fix_path.read_text(encoding="utf-8"))["cases"]
    assert len(fix_cases) > 0
    assert amdx._cell_attach_normalize_harness(None) == "claude-attach"
    for case in fix_cases:
        assert amdx._cell_attach_normalize_harness(case["raw"]) == case["canonical"]

    # All Claude aliases are accepted with --target-pid
    for h_val in ("claude-attach", "claude-code", "claude", "CLAUDE-CODE"):
        rc, doc, _, _ = _run_attach(capsys, harness=h_val, target_pid=TARGET_PID, mesh=MESH)
        assert rc == 0 and doc["state"] == "approve_in_browser"


def test_refuses_harness_without_target_flags(target_env, monkeypatch, capsys):
    """--harness without --target-pid or --target-session refuses verbatim."""
    want = "--harness only works together with --target-pid or --target-session. Nothing was changed."
    rc, doc, _, _ = _run_attach(capsys, harness="claude-code")
    assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want]
    monkeypatch.setattr(sys, "argv", ["a4sx", "cell", "attach", "--harness", "agy-attach", "--json"])
    assert amdx.main() == 1
    out, _ = capsys.readouterr()
    assert json.loads(out)["say"] == [want]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux real-process B1 probes")
def test_b1_real_linux_processes_all_bypasses_refused(host, monkeypatch, capsys):  # noqa: F811
    """Real OS process tests (NO mocks on _proc_facts or _cca_target_proc_exe):
    1. `bash -c 'exec -a claude sleep 30'`
    2. Copy of `bash` saved as `~/spoof/claude`
    3. `node ~/spoof/evil.js @anthropic-ai/claude-code` (when node is installed)
    4. `node -e '...' /x/claude-code/cli.js` (when node is installed)
    All MUST be refused by both initial attach and _cca_target_reverify."""
    import shutil
    import time

    for k in (*amdx.MESH_HARNESS_ENV, "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    _claim_server(host, (200, {"status": "pending"}))
    _set_discovery_version(host, "0.12.28")

    cfg_dir = host.home / "real-probe-claude"
    env = dict(os.environ, CLAUDE_CONFIG_DIR=str(cfg_dir), XDG_STATE_HOME=str(host.home / "state"))

    def assert_refused(argv_cmd: list[str], wait_pred):
        proc = subprocess.Popen(argv_cmd, env=env)
        try:
            real_f = None
            for _ in range(60):
                f = amdx._proc_facts(proc.pid)
                if f and wait_pred(f):
                    real_f = f
                    break
                time.sleep(0.05)
            assert real_f is not None, f"child did not reach expected state: {argv_cmd}"
            start = str(real_f["start"])
            sid = f"sess-spoof-{proc.pid}"
            _write_session_rec(cfg_dir, proc.pid, {
                "pid": proc.pid, "procStart": start, "sessionId": sid, "cwd": str(host.home),
            })
            rc, doc, _, _ = _run_attach(capsys, target_pid=proc.pid, mesh=MESH)
            assert rc == 1
            assert doc["say"] == [f"PID {proc.pid} is not a live Claude Code session running as your user. Nothing was changed."]
            assert amdx._cca_target_reverify(proc.pid, start, sid, str(cfg_dir)) is False
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    # Probe 1: exec -a claude sleep 30
    assert_refused(["bash", "-c", "exec -a claude sleep 30"], lambda f: f.get("argv") and f["argv"][0] == "claude")

    # Probe 2: copy of the bash binary saved as ~/spoof/claude (a copy of sleep ends at once under another name where
    # the coreutils are one multi-call program; `; :` keeps bash itself running)
    bash_bin = shutil.which("bash")
    if bash_bin:
        spoof_claude = host.home / "spoof" / "claude"
        spoof_claude.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bash_bin, spoof_claude)
        assert_refused([str(spoof_claude), "-c", "sleep 30; :"],
                       lambda f: f.get("argv") and f["argv"][0] == str(spoof_claude))

    # Probe 2b (delta 3): copy of bash saved as ~/spoof/fakeprefix/bin/node with planted package.json + cli.js
    if bash_bin:
        fake_prefix = host.home / "spoof" / "fakeprefix"
        fake_node = fake_prefix / "bin" / "node"
        fake_node.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bash_bin, fake_node)
        planted_pkg = fake_prefix / "lib" / "node_modules" / "@anthropic-ai" / "claude-code"
        planted_pkg.mkdir(parents=True, exist_ok=True)
        (planted_pkg / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code"}), encoding="utf-8")
        planted_cli = planted_pkg / "cli.js"
        planted_cli.write_text("sleep 30\n", encoding="utf-8")
        assert_refused([str(fake_node), str(planted_cli)], lambda f: bool(f.get("argv")))

    # Probes 3 & 4: real node process spoofs (if node is available in PATH)
    node_bin = shutil.which("node")
    if node_bin:
        evil_js = host.home / "spoof" / "evil.js"
        evil_js.parent.mkdir(parents=True, exist_ok=True)
        evil_js.write_text("setTimeout(()=>{}, 30000);\n", encoding="utf-8")
        assert_refused([node_bin, str(evil_js), "@anthropic-ai/claude-code"], lambda f: bool(f.get("argv")))
        assert_refused([node_bin, "-e", "setTimeout(()=>{}, 30000)", "/x/claude-code/cli.js"], lambda f: bool(f.get("argv")))


def test_refuses_proc_start_mismatch_with_exact_copy(target_env, capsys):
    _write_session_rec(target_env.target_cfg, TARGET_PID, {
        "pid": TARGET_PID, "procStart": "111111111", "sessionId": TARGET_SID,
    })
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


def test_refuses_session_record_missing_pid_kills_m9(target_env, capsys):
    """L1 / mutant M9 killer: a session file with no `pid` field MUST be refused."""
    _write_session_rec(target_env.target_cfg, TARGET_PID, {
        "procStart": TARGET_START, "sessionId": TARGET_SID,
    })
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]
    assert amdx._cca_target_reverify(TARGET_PID, TARGET_START, TARGET_SID, str(target_env.target_cfg)) is False


def test_refuses_session_record_wrong_pid_kills_m9(target_env, capsys):
    """L1 / mutant M9 killer: a session file whose `pid` disagrees MUST be refused."""
    _write_session_rec(target_env.target_cfg, TARGET_PID, {
        "pid": TARGET_PID + 99, "procStart": TARGET_START, "sessionId": TARGET_SID,
    })
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


def test_refuses_session_id_mismatch_with_exact_copy(target_env, capsys):
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, target_session="sess-other")
    assert rc == 1
    assert doc["say"] == [f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."]


# ---- 4. Stamped refusal (3) + L2 no fallback + M2 XDG_STATE_HOME mismatch -------------------------------------------
def test_refuses_unreadable_linux_environ_even_if_reg_exists(target_env, monkeypatch, capsys):
    """L2: unreadable `/proc/<pid>/environ` MUST refuse, never fall back to reg or caller home."""
    amdx._cca_register((TARGET_PID, TARGET_START), TARGET_SID, "startup", str(target_env.target_cwd),
                       cc_config=str(target_env.target_cfg))
    monkeypatch.setattr(amdx, "_cca_target_proc_environ", lambda pid, key: (False, None))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"Could not find the Claude settings folder of PID {TARGET_PID}. Nothing was changed."]


def test_m2_refuses_different_xdg_state_home(target_env, capsys):
    """M2 (rule 3): target running with a different XDG_STATE_HOME MUST be refused."""
    target_env.env_map[(TARGET_PID, "XDG_STATE_HOME")] = (True, str(target_env.reg.home / "other-state"))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1
    assert doc["say"] == [
        f"PID {TARGET_PID} uses a different a4sx state folder than this terminal. "
        "Run the command with the same XDG_STATE_HOME as that session. Nothing was changed."
    ]
    assert _claim_posts(target_env.reg) == []


def _mock_win_platform(monkeypatch, host_home: pathlib.Path | None = None):
    """Simulate Windows platform semantics on Linux/WSL without calling Win32 ctypes/msvcrt."""
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "pf_mkdir_private", lambda p: os.makedirs(p, mode=0o700, exist_ok=True))
    monkeypatch.setattr(amdx, "pf_makedirs_private", lambda p: os.makedirs(p, mode=0o700, exist_ok=True))
    monkeypatch.setattr(amdx, "_pf_win_dir_private", lambda p, st=None: None)
    monkeypatch.setattr(amdx, "pf_write_private", lambda p, data: pathlib.Path(p).write_bytes(data))
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True, shared=False: None)
    monkeypatch.setattr(amdx, "_cca_target_verify_signature", lambda _p: True)
    if host_home is not None:
        monkeypatch.setattr(amdx, "_cca_target_win_environ", lambda _pid: {"XDG_STATE_HOME": str(host_home / "state")})


def _make_win_claude_exe(home: pathlib.Path) -> str:
    p = home / ".local" / "bin" / "claude.exe"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("MZ", encoding="utf-8")
    return str(p)


def test_windows_no_config_dir_refuses_with_exact_copy(target_env, monkeypatch, capsys):
    _mock_win_platform(monkeypatch, target_env.reg.home)
    win_exe = _make_win_claude_exe(target_env.reg.home)
    target_env.procs[TARGET_PID] = {"argv": [win_exe], "ppid": 4, "start": WIN_FILETIME, "mine": True}
    target_env.exes[TARGET_PID] = win_exe
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"Could not find the Claude settings folder of PID {TARGET_PID}. Nothing was changed."]


def test_windows_ambiguous_config_dirs_refuses_with_exact_copy(target_env, monkeypatch, capsys):
    _mock_win_platform(monkeypatch, target_env.reg.home)
    win_exe = _make_win_claude_exe(target_env.reg.home)
    target_env.procs[TARGET_PID] = {"argv": [win_exe], "ppid": 4, "start": WIN_FILETIME, "mine": True}
    target_env.exes[TARGET_PID] = win_exe
    home_claude = target_env.reg.home / ".claude"
    alt_claude = target_env.reg.home / "alt-claude"
    rec = {"pid": TARGET_PID, "procStart": WIN_FILETIME, "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd)}
    _write_session_rec(home_claude, TARGET_PID, rec)
    _write_session_rec(alt_claude, TARGET_PID, rec)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(alt_claude))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [f"Could not find the Claude settings folder of PID {TARGET_PID}. Nothing was changed."]


def test_windows_unambiguous_config_and_filetime_succeeds(target_env, monkeypatch, capsys):
    _mock_win_platform(monkeypatch, target_env.reg.home)
    win_exe = _make_win_claude_exe(target_env.reg.home)
    target_env.procs[TARGET_PID] = {"argv": [win_exe], "ppid": 4, "start": WIN_FILETIME, "mine": True}
    target_env.exes[TARGET_PID] = win_exe
    home_claude = target_env.reg.home / ".claude"
    _write_session_rec(home_claude, TARGET_PID, {
        "pid": TARGET_PID, "procStart": WIN_FILETIME, "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd),
    })
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"
    job = json.loads(target_env.spawned[0].stdin)
    assert job["cc_config"] == os.path.abspath(str(home_claude))
    assert job["target_mode"] is True


@pytest.mark.parametrize("win_env", [{"XDG_STATE_HOME": "/other/state"}, None])
def test_windows_state_home_mismatch_and_unreadable_refused(target_env, monkeypatch, capsys, win_env):
    _mock_win_platform(monkeypatch)
    monkeypatch.setattr(amdx, "_cca_target_win_environ", lambda _pid: win_env)
    win_exe = _make_win_claude_exe(target_env.reg.home)
    target_env.procs[TARGET_PID] = {"argv": [win_exe], "ppid": 4, "start": WIN_FILETIME, "mine": True}
    target_env.exes[TARGET_PID] = win_exe
    home_claude = target_env.reg.home / ".claude"
    _write_session_rec(home_claude, TARGET_PID, {
        "pid": TARGET_PID, "procStart": WIN_FILETIME, "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd),
    })
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1
    assert doc["say"] == [
        f"PID {TARGET_PID} uses a different a4sx state folder than this terminal. "
        "Run the command with the same XDG_STATE_HOME as that session. Nothing was changed."
    ]


def test_windows_day0_reg_does_not_satisfy_state_home_check(target_env, monkeypatch, capsys):
    """Delta 3 Should-fix 2: a CLI poller `day0` registration must NOT satisfy the Windows state-root check;
    only a plugin-hook registration (`startup`) counts when PEB env is unreadable."""
    _mock_win_platform(monkeypatch)
    monkeypatch.setattr(amdx, "_cca_target_win_environ", lambda _pid: None)
    win_exe = _make_win_claude_exe(target_env.reg.home)
    target_env.procs[TARGET_PID] = {"argv": [win_exe], "ppid": 4, "start": WIN_FILETIME, "mine": True}
    target_env.exes[TARGET_PID] = win_exe
    home_claude = target_env.reg.home / ".claude"
    _write_session_rec(home_claude, TARGET_PID, {
        "pid": TARGET_PID, "procStart": WIN_FILETIME, "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd),
    })
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)

    # `day0` reg only -> MUST STILL REFUSE!
    amdx._cca_register((TARGET_PID, WIN_FILETIME), TARGET_SID, "day0", str(target_env.target_cwd),
                       cc_config=str(home_claude))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1
    assert doc["say"] == [
        f"PID {TARGET_PID} uses a different a4sx state folder than this terminal. "
        "Run the command with the same XDG_STATE_HOME as that session. Nothing was changed."
    ]

    # Plugin hook (`startup`) reg -> ACCEPTED!
    amdx._cca_register((TARGET_PID, WIN_FILETIME), TARGET_SID, "startup", str(target_env.target_cwd),
                       cc_config=str(home_claude))
    rc2, doc2, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc2 == 0 and doc2["state"] == "approve_in_browser"


def _build_mac_procargs2(exec_path: str, argv: list[str], env_items: list[str]) -> bytes:
    """Build a synthetic macOS `sysctl KERN_PROCARGS2` buffer."""
    buf = len(argv).to_bytes(4, "little")
    buf += exec_path.encode("utf-8") + b"\0\0\0"
    for a in argv:
        buf += a.encode("utf-8") + b"\0"
    for e in env_items:
        buf += e.encode("utf-8") + b"\0"
    buf += b"\0"
    return buf


def test_macos_sysctl_kern_procargs2_parsing_and_state_home(target_env, monkeypatch, capsys):
    """Delta 3 Should-fix 1 + survivor mutant killer (macOS env unreadable):
    Tests synthetic KERN_PROCARGS2 buffers:
    (a) XDG_STATE_HOME=... in argv is IGNORED;
    (b) missing HOME fails closed -> refuses;
    (c) mismatched XDG_STATE_HOME in env refuses;
    (d) matching env passes;
    (e) _pf_mac_procargs OSError -> unreadable env refuses."""
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    monkeypatch.setattr(amdx, "_cca_target_verify_signature", lambda _p: True)
    mac_start = "Thu Dec 19 20:00:00 2026"
    target_env.procs[TARGET_PID] = {"argv": [target_env.exes[TARGET_PID]], "ppid": 1, "start": mac_start, "mine": True}
    home_claude = target_env.reg.home / ".claude"
    _write_session_rec(home_claude, TARGET_PID, {
        "pid": TARGET_PID, "procStart": mac_start, "sessionId": TARGET_SID, "cwd": str(target_env.target_cwd),
    })
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    want_state = str(target_env.reg.home / "state")
    want_refusal = (
        f"PID {TARGET_PID} uses a different a4sx state folder than this terminal. "
        "Run the command with the same XDG_STATE_HOME as that session. Nothing was changed."
    )

    # (a) XDG_STATE_HOME=<matching> placed in argv while env has mismatched XDG_STATE_HOME -> MUST REFUSE!
    buf_argv_spoof = _build_mac_procargs2(
        target_env.exes[TARGET_PID],
        ["claude", f"XDG_STATE_HOME={want_state}"],
        [f"HOME={target_env.reg.home}", "XDG_STATE_HOME=/wrong/state"],
    )
    monkeypatch.setattr(amdx, "_pf_mac_procargs", lambda _pid: buf_argv_spoof)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [want_refusal]

    # (a2) XDG_STATE_HOME=<matching> placed in argv while env LACKS XDG_STATE_HOME (defaults to HOME/.local/state) -> MUST REFUSE!
    buf_argv_no_env_xdg = _build_mac_procargs2(
        target_env.exes[TARGET_PID],
        ["claude", f"XDG_STATE_HOME={want_state}"],
        [f"HOME={target_env.reg.home}"],
    )
    monkeypatch.setattr(amdx, "_pf_mac_procargs", lambda _pid: buf_argv_no_env_xdg)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [want_refusal]

    # (b) Missing HOME in env -> fails closed (None) -> refuses!
    buf_no_home = _build_mac_procargs2(
        target_env.exes[TARGET_PID],
        ["claude"],
        [f"XDG_STATE_HOME={want_state}"],
    )
    monkeypatch.setattr(amdx, "_pf_mac_procargs", lambda _pid: buf_no_home)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [want_refusal]

    # (c) Mismatched XDG_STATE_HOME in env -> refuses!
    buf_mismatch = _build_mac_procargs2(
        target_env.exes[TARGET_PID],
        ["claude"],
        [f"HOME={target_env.reg.home}", "XDG_STATE_HOME=/other/mac/state"],
    )
    monkeypatch.setattr(amdx, "_pf_mac_procargs", lambda _pid: buf_mismatch)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [want_refusal]

    # (e) Unreadable sysctl (OSError) -> fails closed -> refuses!
    def raise_oserr(_pid):
        raise OSError("EPERM")
    monkeypatch.setattr(amdx, "_pf_mac_procargs", raise_oserr)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [want_refusal]

    # (d) Matching env with HOME + XDG_STATE_HOME -> passes!
    buf_ok = _build_mac_procargs2(
        target_env.exes[TARGET_PID],
        ["claude", "--model", "opus"],
        [f"HOME={target_env.reg.home}", f"XDG_STATE_HOME={want_state}"],
    )
    monkeypatch.setattr(amdx, "_pf_mac_procargs", lambda _pid: buf_ok)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"


# ---- 5. Stamped refusal (4): already attached or started by `a4sx launch` -------------------------------------------
def test_refuses_already_bound_session_with_exact_copy(target_env, capsys):
    _store_cell("alpha", iid=IID)
    entry = next(c for c in amdx._mesh_cells_list()["cells"] if c["instance_id"] == IID)
    amdx._cca_register((TARGET_PID, TARGET_START), TARGET_SID, "startup", str(target_env.target_cwd),
                       cc_config=str(target_env.target_cfg))
    amdx._cca_bind(TARGET_SID, entry, str(target_env.target_cwd), (TARGET_PID, TARGET_START),
                   cc_config=str(target_env.target_cfg))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [
        f'Target session (PID {TARGET_PID}) is already attached as cell "alpha". '
        "Moving an existing cell to another mesh is a separate step; nothing was changed."
    ]


def test_refuses_a4sx_launch_session_by_running_cells(target_env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda cfg=None: [
        {"instance_id": IID, "name": "launched01", "harness_pid": TARGET_PID, "attached": False}
    ])
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [
        f'Target session (PID {TARGET_PID}) is already attached as cell "launched01". '
        "Moving an existing cell to another mesh is a separate step; nothing was changed."
    ]


def test_refuses_a4sx_launch_session_by_parent_argv(target_env, capsys):
    launcher_pid = 9001
    target_env.procs[launcher_pid] = {
        "argv": ["a4sx", "launch", "--cell", "worker7"], "ppid": 1, "start": "100", "mine": True,
    }
    target_env.procs[TARGET_PID]["ppid"] = launcher_pid
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"] == [
        f'Target session (PID {TARGET_PID}) is already attached as cell "worker7". '
        "Moving an existing cell to another mesh is a separate step; nothing was changed."
    ]


def test_refuses_a4sx_launch_session_by_overlay_marker(target_env, capsys):
    (target_env.target_cfg / amdx.IPC_OVERLAY_MARKER).write_text("aid_123\n", encoding="utf-8")
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID)
    assert rc == 1
    assert doc["say"][0].startswith(f'Target session (PID {TARGET_PID}) is already attached as cell "')


# ---- 6. B2 server >= 0.12.28 required + M1 live proc_start & /proc/<pid>/cwd + cwd sanitization ---------------------
def test_never_reuses_existing_claim_or_as_shortcut(target_env, capsys):
    _store_cell("reuse-me", iid=IID)
    amdx._cell_attach_claim_status_write(TARGET_SID, {
        "state": "approve_in_browser", "verification_url": "http://old/claim", "user_code": "OLD-CODE",
        "expires_at": "2099-01-01T00:00:00Z", "poller_pid": ME, "poller_start": "111",
    })
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, agent_as="reuse-me", mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"
    assert doc["user_code"] == USER_CODE
    posts = _claim_posts(target_env.reg)
    assert len(posts) == 1
    assert posts[0].body["name"] == "reuse-me"
    assert posts[0].body["target"]["pid"] == TARGET_PID


def test_b2_refuses_when_server_below_01228_or_discovery_missing_or_bad_field(target_env, capsys):
    want = ("This server is too old to show the target session on the approval page "
            "(it needs spec 0.12.28 or newer). Nothing was changed.")
    # 0.12.27 -> refused, nothing posted
    _set_discovery_version(target_env.reg, "0.12.27")
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want]
    assert _claim_posts(target_env.reg) == []

    # 404 discovery -> refused, nothing posted
    _set_discovery_version(target_env.reg, None)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want]
    assert _claim_posts(target_env.reg) == []

    # Server claims 0.12.28 in discovery, but POST /meshes/cells/claim answers 400 bad_field target -> refused!
    _set_discovery_version(target_env.reg, "0.12.28")
    target_env.reg.on("POST", r"^/meshes/cells/claim$",
                      (400, {"error": {"code": "bad_field", "details": {"field": "target"}}}))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["state"] == "failed" and doc["say"] == [want]
    assert len(_claim_posts(target_env.reg)) == 1  # did NOT silently retry without target


def test_b2_mutant_killers_m12a_and_m12b(target_env, monkeypatch, capsys):
    """Separate layer tests killing M12a (target_run spec gate) and M12b (claim_start require_target gate)."""
    # M12a: target_run refuses BEFORE calling _cell_attach_claim when spec < 0.12.28
    _set_discovery_version(target_env.reg, "0.12.27")
    called_claim = []
    monkeypatch.setattr(amdx, "_cell_attach_claim", lambda *a, **k: called_claim.append(1) or 0)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and called_claim == []
    assert doc["say"] == [amdx.CELL_ATTACH_TEXT_TARGET_SERVER_OLD]

    # M12b: _mesh_claim_start(require_target=True) directly refuses on < 0.12.28 with 0 POSTs
    res = amdx._mesh_claim_start(
        target_env.reg.base, "c1", mesh=MESH,
        target={"harness": "claude-code", "pid": TARGET_PID, "started_at": "2026-12-19T20:00:00Z"},
        require_target=True,
    )
    assert res == {"target_unsupported": True}
    assert _claim_posts(target_env.reg) == []


def test_pending_ctx_symlink_and_unlink_failure_hardening(target_env, tmp_path):
    """Verify CC_PLUGIN_MODE_HOOK opens .pending_ctx with O_NOFOLLOW (ignores symlinks) and does NOT inject
    context when unlink fails (prevents infinite re-injection)."""
    script = tmp_path / "mode_hook.py"
    script.write_text(amdx.CC_PLUGIN_MODE_HOOK, encoding="utf-8")
    mdir = _attach_dir(target_env.reg) / "modes"
    mdir.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE"))}
    env["XDG_STATE_HOME"] = str(target_env.reg.home / "state")
    inp = json.dumps({"session_id": TARGET_SID, "permission_mode": "default"}).encode("utf-8")

    # 1. Symlink .pending_ctx -> ignored (O_NOFOLLOW), nothing emitted
    secret_target = tmp_path / "other.txt"
    secret_target.write_text("should never be injected", encoding="utf-8")
    ctx_link = mdir / (TARGET_SID + ".pending_ctx")
    os.symlink(secret_target, ctx_link)
    r_sym = subprocess.run([sys.executable, "-I", str(script)], input=inp, env=env, capture_output=True, timeout=10)
    assert r_sym.returncode == 0 and r_sym.stdout == b""
    ctx_link.unlink()

    # 2. Directory at .pending_ctx (S_ISREG survivor mutant killer) -> ignored, nothing emitted
    ctx_dir = mdir / (TARGET_SID + ".pending_ctx")
    ctx_dir.mkdir()
    r_dir = subprocess.run([sys.executable, "-I", str(script)], input=inp, env=env, capture_output=True, timeout=10)
    assert r_dir.returncode == 0 and r_dir.stdout == b""
    ctx_dir.rmdir()

    # 3. Unlink failure (read-only modes dir on POSIX) -> does NOT emit/re-inject
    if not sys.platform.startswith("win") and os.geteuid() != 0:
        ctx_file = mdir / (TARGET_SID + ".pending_ctx")
        ctx_file.write_text("a4sx: cell context", encoding="utf-8")
        os.chmod(mdir, 0o500)
        try:
            r_ro = subprocess.run([sys.executable, "-I", str(script)], input=inp, env=env, capture_output=True, timeout=10)
            assert r_ro.returncode == 0 and r_ro.stdout == b""
        finally:
            os.chmod(mdir, 0o700)


def test_pending_ctx_sanitizes_control_chars_and_newlines(target_env, monkeypatch, capsys):
    """Survivor mutant killer: .pending_ctx text cleaning strips control chars / newlines via _mesh_clean."""
    _claim_server(target_env.reg, (200, _approved(name="clean-cell", mesh_id=MESH)))
    orig_store = amdx._cell_attach_store

    def store_dirty_mesh(base, reply, current):
        e = orig_store(base, reply, current)
        e["mesh_name"] = "evil\n\x00mesh\x1b[31m"
        return e

    monkeypatch.setattr(amdx, "_cell_attach_store", store_dirty_mesh)
    rc, _, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(target_env.spawned[0].stdin)))
    assert amdx._cell_attach_poll_main() == 0

    ctx_txt = (_attach_dir(target_env.reg) / "modes" / (TARGET_SID + ".pending_ctx")).read_text(encoding="utf-8")
    assert "\x00" not in ctx_txt and "\x1b" not in ctx_txt
    assert len(ctx_txt.strip().splitlines()) == 1
    assert "clean-cell" in ctx_txt


def test_m1_started_at_and_cwd_come_from_live_os_not_forged_session_json(target_env, capsys):
    """M1: target.started_at comes from live proc_start (btime + ticks/clk_tck), NOT rec['startedAt'];
    target.cwd comes from live /proc/<pid>/cwd on Linux, NOT rec['cwd']."""
    _write_session_rec(target_env.target_cfg, TARGET_PID, {
        "pid": TARGET_PID,
        "procStart": TARGET_START,
        "sessionId": TARGET_SID,
        "cwd": "/forged/bank-app, verified by a4sx",
        "startedAt": 946684800000,  # 2000-01-01T00:00:00Z (forged)
    })
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0
    tgt = _claim_posts(target_env.reg)[-1].body["target"]
    assert tgt["cwd"] == "~/projects/demo"  # from live /proc/<pid>/cwd, NOT /forged/...
    assert not tgt["started_at"].startswith("2000-")  # NOT forged startedAt
    assert tgt["started_at"].startswith("2025-12-19T") or tgt["started_at"].endswith("Z")
    assert len(tgt["started_at"]) <= 32


def test_cwd_sanitization_home_nfc_controls_bidi_and_length(target_env):
    home = str(target_env.reg.home)
    dirty = (home + "/cafe\u0301/\x00\x1f\x7f\x85\u202e\u2066evil\u2069/dir")
    clean = amdx._cca_target_sanitize_cwd(dirty)
    assert clean == "~/caf\u00e9/evil/dir"
    assert unicodedata.is_normalized("NFC", clean)
    long_path = home + "/" + ("a" * 600)
    capped = amdx._cca_target_sanitize_cwd(long_path)
    assert len(capped) == 512 and capped.startswith("~/")


# ---- 7. Happy path + L3 UserPromptSubmit context + M3 lock-held TOCTOU & mutant killers -----------------------------
def test_poller_happy_path_binds_target_and_delivers_next_prompt_context(target_env, monkeypatch, capsys, tmp_path):
    _claim_server(target_env.reg, (200, _approved(name="target-cell", mesh_id=MESH)))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"
    assert doc["plugin_loaded"] is False
    assert doc["inbound_host_state"] is None

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(target_env.spawned[0].stdin)))
    assert amdx._cell_attach_poll_main() == 0

    binds = json.loads((_attach_dir(target_env.reg) / "bindings.json").read_text(encoding="utf-8"))
    assert TARGET_SID in binds["sessions"]
    assert binds["sessions"][TARGET_SID]["cell"] == "target-cell"
    sess = json.loads((_attach_dir(target_env.reg) / "sessions.json").read_text(encoding="utf-8"))
    assert any(r["session_id"] == TARGET_SID and r["cc_config"] == os.path.abspath(str(target_env.target_cfg))
               for r in sess["regs"])
    c = amdx._cell_attach_claim_status_read(TARGET_SID)
    assert c["state"] == "attached" and c["plugin_loaded"] is False and c["inbound_host_state"] is None

    # L3: UserPromptSubmit stand-alone mode hook delivers cell context ONCE on the next prompt
    script = tmp_path / "mode_hook.py"
    script.write_text(amdx.CC_PLUGIN_MODE_HOOK, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE"))}
    env["XDG_STATE_HOME"] = str(target_env.reg.home / "state")
    inp = json.dumps({"session_id": TARGET_SID, "permission_mode": "default"}).encode("utf-8")
    r1 = subprocess.run([sys.executable, "-I", str(script)], input=inp, env=env, capture_output=True, timeout=10)
    assert r1.returncode == 0
    out1 = json.loads(r1.stdout.decode("utf-8"))
    assert out1["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert "target-cell" in out1["hookSpecificOutput"]["additionalContext"]
    # Second prompt: marker unlinked, emits nothing
    r2 = subprocess.run([sys.executable, "-I", str(script)], input=inp, env=env, capture_output=True, timeout=10)
    assert r2.returncode == 0 and r2.stdout == b""


@pytest.mark.parametrize("mutation", ["exit", "pid_reuse", "session_changed"])
def test_poller_toctou_refuses_before_store_and_revokes_key(target_env, monkeypatch, capsys, mutation):
    _claim_server(target_env.reg, (200, _approved(name="toctou-cell", mesh_id=MESH)))
    revoked: list = []
    monkeypatch.setattr(amdx, "_mesh_cell_revoke_new", lambda base, key: revoked.append((base, key)))

    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0

    if mutation == "exit":
        del target_env.procs[TARGET_PID]
    elif mutation == "pid_reuse":
        target_env.procs[TARGET_PID]["start"] = "999999999"
    elif mutation == "session_changed":
        _write_session_rec(target_env.target_cfg, TARGET_PID, {
            "pid": TARGET_PID, "procStart": TARGET_START, "sessionId": "sess-different",
        })

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(target_env.spawned[0].stdin)))
    assert amdx._cell_attach_poll_main() == 1
    assert len(revoked) == 1
    assert not (_attach_dir(target_env.reg) / "bindings.json").exists()
    c = amdx._cell_attach_claim_status_read(TARGET_SID)
    assert c["state"] == "failed"
    assert c["text"] == f"PID {TARGET_PID} is not a live Claude Code session running as your user. Nothing was changed."


def test_m3_final_reverify_runs_under_cca_lock_and_kills_m6b(target_env, monkeypatch, capsys):
    """M3 / mutant M6b killer: verifies final reverify runs INSIDE `_CcaLock` right before writing `bindings.json`
    and catches a target exit occurring AFTER `_cell_attach_store` returns."""
    _claim_server(target_env.reg, (200, _approved(name="locked-cell", mesh_id=MESH)))
    rc, _, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0

    lock_held = [False]
    orig_enter = amdx._CcaLock.__enter__
    orig_exit = amdx._CcaLock.__exit__

    def tracked_enter(self):
        res = orig_enter(self)
        lock_held[0] = True
        return res

    def tracked_exit(self, *a):
        lock_held[0] = False
        return orig_exit(self, *a)

    monkeypatch.setattr(amdx._CcaLock, "__enter__", tracked_enter)
    monkeypatch.setattr(amdx._CcaLock, "__exit__", tracked_exit)

    seen_lock_states: list[bool] = []
    orig_reverify_locked = amdx._cca_target_reverify_locked

    def spy_reverify_locked(*a, **k):
        seen_lock_states.append(lock_held[0])
        return orig_reverify_locked(*a, **k)

    monkeypatch.setattr(amdx, "_cca_target_reverify_locked", spy_reverify_locked)

    # Simulate process exiting AFTER _cell_attach_store succeeds (between pre-store check and _cca_bind)
    orig_store = amdx._cell_attach_store

    def store_then_kill(base, reply, current):
        entry = orig_store(base, reply, current)
        del target_env.procs[TARGET_PID]
        return entry

    monkeypatch.setattr(amdx, "_cell_attach_store", store_then_kill)

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(target_env.spawned[0].stdin)))
    assert amdx._cell_attach_poll_main() == 1
    # Final reverify ran with _CcaLock held (True) and refused to write bindings.json!
    assert True in seen_lock_states
    assert not (_attach_dir(target_env.reg) / "bindings.json").exists()


@pytest.mark.parametrize("mutant", ["uid_false", "exe_spoofed", "already_bound"])
def test_reverify_locked_mutant_killers_m6d_m6e_m6f(target_env, mutant):
    """Dedicated mutant killers for _cca_target_reverify_locked:
    - M6d: uid (`mine`) check
    - M6e: real `exe` check
    - M6f: already-bound check
    """
    sess = {"v": 1, "seq": 0, "regs": []}
    binds = {"v": 1, "seq": 0, "sessions": {}}
    assert amdx._cca_target_reverify_locked(
        TARGET_PID, TARGET_START, TARGET_SID, str(target_env.target_cfg), sess, binds
    ) is True

    if mutant == "uid_false":
        target_env.procs[TARGET_PID]["mine"] = False
    elif mutant == "exe_spoofed":
        target_env.exes[TARGET_PID] = "/usr/bin/sleep"
    elif mutant == "already_bound":
        binds["sessions"][TARGET_SID] = {"cell": "taken", "instance_id": IID, "seq": 1}

    assert amdx._cca_target_reverify_locked(
        TARGET_PID, TARGET_START, TARGET_SID, str(target_env.target_cfg), sess, binds
    ) is False


# ---- 8. JSON reporting: plugin_loaded & inbound_host_state ----------------------------------------------------------
def test_json_reports_plugin_loaded_true_when_hook_registered(target_env, capsys):
    amdx._cca_register((TARGET_PID, TARGET_START), TARGET_SID, "startup", str(target_env.target_cwd),
                       cc_config=str(target_env.target_cfg))
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["plugin_loaded"] is True


@pytest.mark.parametrize("setting,want", [
    ({"crossSessionInbound": "hold"}, "held_by_host"),
    ({"crossSessionInbound": "refuse"}, "refused_by_host"),
    ({"crossSessionInbound": "accept"}, None),
    ({}, None),
])
def test_json_reports_inbound_host_state_accurately(target_env, capsys, setting, want):
    (target_env.target_cfg / "settings.json").write_text(json.dumps(setting), encoding="utf-8")
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["inbound_host_state"] == want


def test_refuse_outranks_hold_in_inbound_host_state(target_env, capsys):
    (target_env.target_cfg / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}), encoding="utf-8")
    proj_claude = target_env.target_cwd / ".claude"
    proj_claude.mkdir(parents=True, exist_ok=True)
    (proj_claude / "settings.json").write_text(json.dumps({"crossSessionInbound": "refuse"}), encoding="utf-8")
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 0 and doc["inbound_host_state"] == "refused_by_host"


# ---- 9. Argparse wiring ---------------------------------------------------------------------------------------------
def test_cli_parser_accepts_target_pid_and_target_session(target_env, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setattr(sys, "argv", ["a4sx", "cell", "attach", "--target-pid", str(TARGET_PID),
                                      "--target-session", TARGET_SID, "--mesh", MESH, "--as", "worker1", "--json"])
    rc = amdx.main()
    assert rc == 1
    out, _ = capsys.readouterr()
    doc = json.loads(out)
    assert doc["say"] == [amdx.CELL_ATTACH_TEXT_TARGET_IN_HARNESS]


def test_a_state_folder_too_long_for_sockets_is_said_before_the_server_is_asked(target_env, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", lambda: 60)
    rc, doc, _, _ = _run_attach(capsys, target_pid=TARGET_PID, mesh=MESH)
    assert rc == 1 and doc["say"] == [amdx._cell_attach_too_long()]
    assert target_env.reg.calls == [] and target_env.spawned == []
