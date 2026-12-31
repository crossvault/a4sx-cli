"""Tests for #2895: prove a new Claude sign-in with the cell's first start using a stand-in driver."""
from __future__ import annotations

import io
import json
import threading
import time
from pathlib import Path

from cli import amdx


class _FakeProc:
    """Stand-in Claude Code stream-json process (B1) that reads one user turn and emits a scripted result."""

    def __init__(self, result_event: dict, seen_turns: list[str]):
        self._result_event = result_event
        self._seen_turns = seen_turns
        self.returncode = None
        self.pid = 42424
        self._r, self._w = io.BytesIO(), None
        import os
        rfd, wfd = os.pipe()
        self.stdout = os.fdopen(rfd, "rb", buffering=0)
        self._out_w = os.fdopen(wfd, "wb", buffering=0)
        self.stderr = io.BytesIO(b"")
        irfd, iwfd = os.pipe()
        self.stdin = os.fdopen(iwfd, "wb", buffering=0)
        self._in_r = os.fdopen(irfd, "rb", buffering=0)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _emit(self, obj: dict) -> None:
        self._out_w.write((json.dumps(obj) + "\n").encode("utf-8"))
        self._out_w.flush()

    def _serve(self) -> None:
        try:
            self._emit({"type": "system", "subtype": "init", "session_id": "sess-standin-1"})
            for raw in self._in_r:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                msg = json.loads(line)
                if msg.get("type") == "user":
                    text = msg["message"]["content"][0]["text"]
                    self._seen_turns.append(text)
                    self._emit(self._result_event)
                    break
        except Exception:
            pass
        finally:
            try:
                self._out_w.close()
            except OSError:
                pass
            try:
                self._in_r.close()
            except OSError:
                pass
            self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self._thread.join(timeout=timeout)
        return self.returncode if self.returncode is not None else 0

    def terminate(self):
        try:
            self.stdin.close()
        except OSError:
            pass
        self.returncode = 0

    kill = terminate


def _run_standin(tmp_path: Path, result_event: dict, token: str):
    cell_dir = tmp_path / "cell"
    cell_dir.mkdir(parents=True, exist_ok=True)
    tok_path = Path(amdx._deploy_signin_path(str(cell_dir)))
    tok_path.write_text(token + "\n", encoding="utf-8")
    cell = {"name": "win-cell", "account": r"PC\alice"}
    auth = {"CLAUDE_CODE_OAUTH_TOKEN": token}
    tok_hash = amdx._deploy_signin_needs_proof(str(cell_dir), auth)
    assert tok_hash is not None

    seen_turns: list[str] = []
    outcomes: list[tuple[str, object]] = []
    drv_ref = []

    def on_proved(outcome, cea):
        outcomes.append((outcome, cea))
        amdx._deploy_signin_record_proof(str(cell_dir), cell, tok_hash, outcome, cea)
        if drv_ref:
            drv_ref[0].stop()

    def popen(_argv, **_kw):
        return _FakeProc(result_event, seen_turns)

    def on_driver(drv):
        drv_ref.append(drv)

    rc = amdx.claude_stream_run(
        "fake-claude",
        str(cell_dir),
        auth=auth,
        cell="win-cell",
        popen=popen,
        on_driver=on_driver,
        prove_signin=amdx.DEPLOY_SIGNIN_PROVE_PROMPT,
        on_signin_proved=on_proved,
    )
    return cell_dir, cell, tok_hash, seen_turns, outcomes, rc


def test_2895_accepted_proving_turn_marks_proven_and_runs_only_once_per_signin(tmp_path: Path, capsys):
    cea_epoch = int(time.time()) + 7 * 86400
    cea_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(cea_epoch))
    ev = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "OK",
        "credential_expires_at": cea_iso,
    }
    cell_dir, cell, tok_hash, seen_turns, outcomes, _rc = _run_standin(tmp_path, ev, "sk-ant-oat01-valid-token")

    assert seen_turns == [amdx.DEPLOY_SIGNIN_PROVE_PROMPT]
    assert outcomes == [("proven", float(cea_epoch))]
    st = amdx._deploy_read_json(str(cell_dir / amdx.DEPLOY_STATUS_FILE))
    assert st["signin_proof"]["state"] == "proven"
    assert st["signin_proof"]["token_sha256"] == tok_hash
    assert st["credential_expires_at"] == float(cea_epoch)
    assert Path(amdx._deploy_signin_path(str(cell_dir))).exists()

    # Wait & report prints "Signed in." ONLY after proof
    assert amdx._deploy_wait_signin_proof(str(cell_dir), tok_hash, timeout_s=0.5) == "proven"
    assert amdx._deploy_signin_report_proof(str(cell_dir), cell, "proven") is True
    err = capsys.readouterr().err
    assert "Signed in." in err

    # Second start with the SAME token does NOT need proof again
    assert amdx._deploy_signin_needs_proof(str(cell_dir), {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-valid-token"}) is None
    # A NEW token DOES need proof again
    assert amdx._deploy_signin_needs_proof(str(cell_dir), {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-newer-token"}) is not None


def test_2895_rejected_proving_turn_discards_token_and_never_says_signed_in(tmp_path: Path, capsys):
    ev = {
        "type": "result",
        "subtype": "error",
        "is_error": True,
        "api_error_status": 401,
        "api_error_type": "authentication_error",
        "result": "Not logged in",
    }
    cell_dir, cell, tok_hash, seen_turns, outcomes, _rc = _run_standin(tmp_path, ev, "sk-ant-oat01-bad-token")

    assert seen_turns == [amdx.DEPLOY_SIGNIN_PROVE_PROMPT]
    assert outcomes == [("rejected", None)]
    # Rejected token is NOT kept
    assert not Path(amdx._deploy_signin_path(str(cell_dir))).exists()
    st = amdx._deploy_read_json(str(cell_dir / amdx.DEPLOY_STATUS_FILE))
    assert st["signin_proof"]["state"] == "rejected"
    assert st["state"] == "signin_expired"

    assert amdx._deploy_wait_signin_proof(str(cell_dir), tok_hash, timeout_s=0.5) == "rejected"
    assert amdx._deploy_signin_report_proof(str(cell_dir), cell, "rejected") is False
    err = capsys.readouterr().err
    assert "Signed in." not in err
    assert "Claude did not accept the sign-in that was captured, and it was not kept." in err


def test_2895_offline_proving_turn_keeps_token_and_prints_cant_check(tmp_path: Path, capsys):
    ev = {
        "type": "result",
        "subtype": "error",
        "is_error": True,
        "result": "Connection error: ECONNREFUSED",
    }
    cell_dir, cell, tok_hash, seen_turns, outcomes, _rc = _run_standin(tmp_path, ev, "sk-ant-oat01-offline-token")

    assert seen_turns == [amdx.DEPLOY_SIGNIN_PROVE_PROMPT]
    assert outcomes == [("unverified", None)]
    # Offline does NOT discard the sign-in
    assert Path(amdx._deploy_signin_path(str(cell_dir))).exists()
    st = amdx._deploy_read_json(str(cell_dir / amdx.DEPLOY_STATUS_FILE))
    assert st["signin_proof"]["state"] == "unverified"

    assert amdx._deploy_wait_signin_proof(str(cell_dir), tok_hash, timeout_s=0.5) == "unverified"
    assert amdx._deploy_signin_report_proof(str(cell_dir), cell, "unverified") is True
    err = capsys.readouterr().err
    assert "Signed in." not in err
    assert "couldn't check it yet (no connection to Claude)" in err


def test_2895_finish_signin_proof_logs_callback_error(tmp_path: Path):
    logged: list[dict] = []
    calls: list[tuple[str, object]] = []

    def boom_cb(outcome, cred_expires):
        calls.append((outcome, cred_expires))
        raise RuntimeError("disk full recording proof")

    drv = amdx._CStreamDriver(
        lambda _s: ["fake-claude"],
        {},
        str(tmp_path),
        log=logged.append,
        on_signin_proved=boom_cb,
    )
    drv._finish_signin_proof("proven", 1234567890)
    # Must still fire at most once even after raising.
    drv._finish_signin_proof("rejected", None)

    assert calls == [("proven", 1234567890)]
    errs = [ev for ev in logged if ev.get("kind") == "signin_proof_cb_error"]
    assert len(errs) == 1
    assert errs[0]["outcome"] == "proven"
    assert errs[0]["error"] == "RuntimeError"
    assert "disk full recording proof" in errs[0]["detail"]
