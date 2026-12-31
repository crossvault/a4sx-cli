"""amdx 0.8.9 `push` client-scrub transparency (bug 2026-09-26): the client scrub silently rewrote a
lesson's deliberately fake `Bearer not-a-real-token` and the server then reported "0 redactions", so a
seller published bytes that differed from what they reviewed. push must now report the client scrub
(lines + per-rule counts), the local vs uploaded sha256, keep server/client counts apart, offer
--dry-run (no network) and --fail-on-scrub, and never print a matched value."""
import hashlib
import io
import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_push_scrub", cache=False)

FAKE = "not-a-real-token"                      # the lesson's deliberately fake bearer value
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"          # token-shaped, assembled so the file itself doesn't hold one
SECRETS = (FAKE, GH, GH[4:])

ROWS = [
    {"sessionId": "sid-1", "type": "user", "message": {"content": f'curl -H "Authorization: Bearer {FAKE}" x'}},
    {"type": "assistant", "message": {"content": "no secrets on this line"}},
    {"type": "user", "message": {"content": f"Bearer {FAKE} and {GH}"}},
    {"type": "assistant", "message": {"content": "clean"}},
]


def _file(tmp_path, rows=ROWS) -> pathlib.Path:
    f = tmp_path / "t.jsonl"
    f.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return f


def _args(f, **kw):
    base = dict(jsonl=str(f), latest=False, no_scrub=False, dry_run=False, fail_on_scrub=False,
                tag=None, id=None, desc=None, label="lbl", title=None, into=None, parent=None, compact=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


class _Net:
    """Records every network-ish call; `_http` answers like the server (which scrubbed 0 more)."""
    def __init__(self, monkeypatch, server_redactions=0):
        self.calls = []
        self.sent = None
        monkeypatch.setattr(amdx, "_load_lib", lambda: (self.calls.append("load_lib"), {"base": "http://localhost:1"})[1])
        monkeypatch.setattr(amdx, "_load_session", lambda: (self.calls.append("load_session"), "tok")[1])
        monkeypatch.setattr(amdx, "_read_lineage", lambda sid: None)

        def _http(method, base, path, **k):
            self.calls.append(("http", method, path))
            self.sent = k.get("data_bytes")
            return 201, {"collection": "c-1", "version": "v1", "redactions": server_redactions,
                         "redaction_rules": {"pii.email": server_redactions} if server_redactions else {}}
        monkeypatch.setattr(amdx, "_http", _http)
        monkeypatch.setattr(amdx, "_hint", lambda *_: None)


def test_scrub_detail_counts_changed_lines_and_rules():
    text = "".join(json.dumps(r) + "\n" for r in ROWS)
    out, counts, hits = amdx.scrub_detail(text)
    assert counts == {"bearer": 2, "github_token": 1}
    assert sorted({h["line"] for h in hits}) == [1, 3]           # 3 hits on 2 distinct lines
    assert all(set(h) <= {"line", "col", "rule", "chars", "to_line"} for h in hits)   # no value field
    assert amdx.scrub(text) == (out, counts)                     # legacy wrapper unchanged
    assert FAKE not in out and GH not in out
    assert amdx._scrub_summary(counts, hits).startswith("client scrub: 2 lines changed (bearer: 2, github_token: 1)")


def test_pem_line_numbers_stay_on_the_original_file():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nabc\ndef\n-----END RSA PRIVATE KEY-----"
    text = f"line1\n{pem}\nline6 Bearer {FAKE}\n"
    _, counts, hits = amdx.scrub_detail(text)
    assert counts == {"private_key": 1, "bearer": 1}
    assert [(h["rule"], h["line"], h.get("to_line")) for h in hits] == [("private_key", 2, 5), ("bearer", 6, None)]


def test_push_reports_client_scrub_and_shas(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path)
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(f)) == 0
    cap = capsys.readouterr()
    local = hashlib.sha256(f.read_bytes()).hexdigest()
    uploaded = hashlib.sha256(net.sent).hexdigest()
    assert local != uploaded
    assert f"{amdx.PROG} push: client scrub: 2 lines changed (bearer: 2, github_token: 1) — lines 1, 3" in cap.err
    assert f"local sha256    {local}" in cap.err
    assert f"uploaded sha256 {uploaded} — DIFFERS from the local file (the client scrub rewrote it)" in cap.err
    body = json.loads(cap.out)
    cs = body["client_scrub"]
    assert cs["lines_changed"] == 2 and cs["rules"] == {"bearer": 2, "github_token": 1} and cs["lines"] == [1, 3]
    assert cs["local_sha256"] == local and cs["uploaded_sha256"] == uploaded and cs["identical"] is False
    # server count shown separately, never merged with the client count
    assert body["redactions"] == 0
    assert "server scrub: 0 replacements, counted on the uploaded bytes; the 2 client-side line change(s) " \
           "above are NOT included" in cap.err


def test_push_clean_file_reports_identical_sha(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path, rows=[ROWS[1], ROWS[3]])
    net = _Net(monkeypatch, server_redactions=1)
    assert amdx.cmd_push(_args(f)) == 0
    cap = capsys.readouterr()
    assert net.sent == f.read_bytes()
    assert "client scrub: 0 lines changed" in cap.err
    assert "(identical to the local file)" in cap.err
    assert "server scrub: 1 replacement (pii.email: 1), counted on the uploaded bytes" in cap.err


def test_no_scrub_uploads_the_local_bytes(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path)
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(f, no_scrub=True)) == 0
    cap = capsys.readouterr()
    assert net.sent == f.read_bytes()
    assert "client scrub: skipped (--no-scrub)" in cap.err
    assert json.loads(cap.out)["client_scrub"]["identical"] is True


def test_dry_run_makes_no_network_call(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path)
    net = _Net(monkeypatch)
    monkeypatch.setattr(amdx, "_http_open", lambda *a, **k: pytest.fail("dry-run must not touch the network"))
    assert amdx.cmd_push(_args(f, dry_run=True)) == 0
    out = capsys.readouterr().out
    assert net.calls == []                       # no config/session load, no http
    assert "line 1 col" in out and "line 3 col" in out
    assert out.count("bearer  [masked 16 chars]") == 2
    assert "github_token  [masked" in out
    assert "dry run — nothing uploaded" in out
    assert "(DIFFERS from the local file)" in out


@pytest.mark.parametrize("dry", [False, True])
def test_fail_on_scrub_exits_nonzero_and_uploads_nothing(monkeypatch, tmp_path, capsys, dry):
    f = _file(tmp_path)
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(f, fail_on_scrub=True, dry_run=dry)) == amdx.FAIL_ON_SCRUB_EXIT != 0
    assert not any(isinstance(c, tuple) and c[0] == "http" for c in net.calls)
    assert net.sent is None


def test_fail_on_scrub_passes_a_clean_file(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path, rows=[ROWS[1]])
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(f, fail_on_scrub=True)) == 0
    assert net.sent == f.read_bytes()


def test_fail_on_scrub_and_no_scrub_conflict(monkeypatch, tmp_path):
    f = _file(tmp_path)
    _Net(monkeypatch)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_push(_args(f, fail_on_scrub=True, no_scrub=True))
    assert "can't use `--no-scrub` and `--fail-on-scrub` together" in str(e.value)


@pytest.mark.parametrize("kw", [{}, {"dry_run": True}, {"fail_on_scrub": True}])
def test_no_secret_values_in_any_output(monkeypatch, tmp_path, capsys, kw):
    f = _file(tmp_path)
    _Net(monkeypatch)
    amdx.cmd_push(_args(f, **kw))
    cap = capsys.readouterr()
    for s in SECRETS:
        assert s not in cap.out and s not in cap.err


def test_cli_flags_are_wired(monkeypatch, tmp_path, capsys):
    f = _file(tmp_path)
    monkeypatch.setattr(amdx.sys, "argv", ["amdx", "push", str(f), "--dry-run", "--fail-on-scrub"])
    monkeypatch.setattr(amdx.sys, "stderr", io.StringIO())
    assert amdx.main() == amdx.FAIL_ON_SCRUB_EXIT
