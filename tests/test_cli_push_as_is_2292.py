"""#2292 (3b): `a4sx push --as-is` — a private copy stored exactly as the file (#2292 + #2328 A).

* The upload is the local file byte for byte (no client scrub, no UTF-8 repair), sent with
  `store=as_is` and its sha256.
* Values that look like secrets are counted and named by line first: a warning, never a stop.
* The push says plainly what was stored, refuses an older server that scrubbed it instead, and a
  sha256 that does not match.
* A fetched as-is copy that does not match its sha256 is refused before anything is written.
Every value is synthetic.
"""
import base64
import hashlib
import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_push_as_is", cache=False)

GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"          # token-shaped, assembled so the file itself doesn't hold one
# deliberately not what a JSON dump writes (two spaces, a stray byte that is not UTF-8): byte for byte
BODY = (b'{"sessionId": "sid-1",  "type": "user", "message": {"content": "my home /home/alice"}}\n'
        b'{"type": "user", "message": {"content": "token ' + GH.encode() + b'"}}\n'
        b'{"type": "assistant", "message": {"content": "caf\xe9"}}\n')


def _file(tmp_path, body=BODY) -> pathlib.Path:
    f = tmp_path / "t.jsonl"
    f.write_bytes(body)
    return f


def _args(f, **kw):
    base = dict(jsonl=str(f), latest=False, no_scrub=False, keep_pii=False, dry_run=False, fail_on_scrub=False,
                tag=None, id=None, desc=None, label="backup", title=None, into=None, parent=None, compact=False,
                as_is=True)
    base.update(kw)
    return types.SimpleNamespace(**base)


class _Net:
    def __init__(self, monkeypatch, reply=None):
        self.calls, self.sent, self.reply = [], None, reply
        monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
        monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
        monkeypatch.setattr(amdx, "_hint", lambda *_: None)

        def _http(method, base, path, **k):
            self.calls.append((method, path, k.get("headers")))
            self.sent = k.get("data_bytes")
            sha = hashlib.sha256(self.sent).hexdigest()
            r = self.reply(sha) if self.reply else {
                "collection": "col-lib-sid1-asis", "session": "lib-sid1-asis", "version": "v0.0.1",
                "as_is": True, "sha256": sha, "bytes": len(self.sent), "likely_secrets": {},
                "kept_versions": 5, "pruned_versions": [], "deletes_on": "2026-12-22"}
            return 201, r
        monkeypatch.setattr(amdx, "_http", _http)


def test_the_upload_is_the_file_byte_for_byte_and_the_push_says_what_was_stored(monkeypatch, tmp_path, capsys):
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(_file(tmp_path))) == 0
    cap = capsys.readouterr()
    assert net.sent == BODY
    method, path, hdrs = net.calls[0]
    assert method == "POST" and path.startswith("/library/push?") and "store=as_is" in path and "label=backup" in path
    assert hdrs["X-Content-SHA256"] == hashlib.sha256(BODY).hexdigest()
    sha = hashlib.sha256(BODY).hexdigest()
    assert (f"stored as is, not scrubbed: byte-identical to your file (sha256 {sha}), private to you "
            "and encrypted at rest with a key for your account alone") in cap.err
    assert "it can't be published, shared or sold" in cap.err
    assert "the newest 5 versions are kept; this copy is deleted on 2026-12-22 unless you push or fetch it again" in cap.err
    assert "WARNING: this file contains 1 value that looks like a secret (github_token: 1), line 2." in cap.err
    assert GH not in cap.err and GH not in cap.out                       # never the value itself
    assert "client scrub" not in cap.err
    assert json.loads(cap.out)["status"] == "stored as is (private)"


def test_a_dry_run_shows_the_warning_and_uploads_nothing(monkeypatch, tmp_path, capsys):
    net = _Net(monkeypatch)
    assert amdx.cmd_push(_args(_file(tmp_path), dry_run=True)) == 0
    out = capsys.readouterr().out
    assert net.calls == [] and "dry run — nothing uploaded" in out and "github_token: 1" in out
    assert "(identical to the local file: an as-is copy is never scrubbed)" in out


@pytest.mark.parametrize("kw,flag", [({"keep_pii": True}, "--keep-pii"), ({"no_scrub": True}, "--no-scrub"),
                                     ({"into": "col-x"}, "--into"), ({"fail_on_scrub": True}, "--fail-on-scrub"),
                                     ({"compact": True}, "--compact"), ({"parent": "p"}, "--parent")])
def test_flags_that_do_not_go_with_as_is_are_refused(monkeypatch, tmp_path, kw, flag):
    net = _Net(monkeypatch)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_push(_args(_file(tmp_path), **kw))
    assert f"--as-is and {flag} don't go together" in str(e.value) and net.calls == []


def test_an_older_server_that_scrubbed_it_instead_is_named(monkeypatch, tmp_path):
    _Net(monkeypatch, reply=lambda sha: {"collection": "col-lib-sid1", "version": "v0.0.1", "redactions": 3})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_push(_args(_file(tmp_path)))
    assert "stored a SCRUBBED copy (col-lib-sid1) instead. Nothing was stored as is." in str(e.value)


def test_a_sha256_the_server_recorded_differently_is_refused(monkeypatch, tmp_path):
    _Net(monkeypatch, reply=lambda sha: {"collection": "c", "as_is": True, "sha256": "0" * 64})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_push(_args(_file(tmp_path)))
    assert "not your file's" in str(e.value)


def test_a_dedup_names_the_label_it_applied(monkeypatch, tmp_path, capsys):
    _Net(monkeypatch, reply=lambda sha: {"collection": "c", "version": "v0.0.3", "as_is": True, "sha256": sha,
                                         "deduped": True, "label_set": "handoff", "kept_versions": 5,
                                         "likely_secrets": {"secret.token": 2}})
    assert amdx.cmd_push(_args(_file(tmp_path))) == 0
    err = capsys.readouterr().err
    assert "no new version (same content as v0.0.3); label set to handoff" in err
    assert "the server's scan also counts values that look like secrets (secret.token: 2)" in err


def test_a_fetched_as_is_copy_must_match_its_sha256():
    good = {"as_is": {"sha256": hashlib.sha256(BODY).hexdigest()}}
    amdx._verify_as_is(good, BODY, "a4sx fetch")                 # matches: nothing happens
    amdx._verify_as_is({}, b"anything", "a4sx fetch")             # not an as-is copy: nothing to check
    with pytest.raises(SystemExit) as e:
        amdx._verify_as_is(good, BODY + b"x", "a4sx fetch")
    assert "does not match its sha256" in str(e.value) and "Nothing was written" in str(e.value)


def test_fetch_refuses_a_mismatching_as_is_copy_before_writing(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_resolve_lib_or_acquire", lambda b, t, n: {"id": "col-lib-sid1-asis"})
    monkeypatch.setattr(amdx, "CACHE_DIR", str(tmp_path / "cache"))
    member = {"id": "lib-sid1-asis", "kind": "session", "as_is": {"sha256": "1" * 64},
              "files": [{"path": "transcript.jsonl", "content_b64": base64.b64encode(BODY).decode()}]}
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"members": [member]}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_fetch(types.SimpleNamespace(name="backup", session=None))
    assert "does not match its sha256" in str(e.value)
    assert not (tmp_path / "cache").exists()


def test_two_values_read_in_the_plural_and_no_kept_count_claims_nothing():
    assert amdx._asis_scan_line({"bearer": 2}, [1, 3]).startswith(
        "WARNING: this file contains 2 values that look like secrets (bearer: 2), lines 1, 3.")
    lines = amdx._push_as_is_lines({"deduped": True, "version": "v0.0.2"}, "ab" * 32)
    assert not any("kept" in ln for ln in lines)
    skipped = amdx._push_as_is_lines({"secret_scan": "skipped", "kept_versions": 5}, "ab" * 32)
    assert any("couldn't run its own scan" in ln for ln in skipped)


def test_the_hint_names_the_entry_and_only_offers_a_resume_it_can_do(monkeypatch, tmp_path):
    hints = []
    _Net(monkeypatch)
    monkeypatch.setattr(amdx, "_hint", hints.append)
    assert amdx.cmd_push(_args(_file(tmp_path), label="session-abcd")) == 0
    assert "col-lib-sid1-asis" in hints[-1] and "session-abcd" not in hints[-1]
    nosid = tmp_path / "codex.jsonl"
    nosid.write_bytes(b'{"type": "session_meta", "payload": {}}\n')
    assert amdx.cmd_push(_args(nosid)) == 0
    assert "can't restore it yet" in hints[-1] and "resume it any time" not in hints[-1]


def test_an_unavailable_vault_is_said_at_once_without_retries(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx.time, "sleep", lambda s: calls.append(("sleep", s)))

    def _http(method, base, path, **k):
        calls.append(path)
        return 503, {"error": {"code": "as_is_unavailable", "message": "the vault is sealed"}}
    monkeypatch.setattr(amdx, "_http", _http)
    with pytest.raises(SystemExit):
        amdx.cmd_push(_args(_file(tmp_path)))
    assert len([c for c in calls if isinstance(c, str)]) == 1 and not [c for c in calls if isinstance(c, tuple)]


def test_a_retried_as_is_push_sends_one_key_and_the_same_mode_and_takes_the_replay(monkeypatch, tmp_path, capsys):
    """#2346 review nit 2 (#2443 on the server: the key is qualified by its store mode): a lost first attempt is sent
    again with the SAME Idempotency-Key, the same `store=as_is` and the same bytes, and the server's 200 replay (with
    its `deletes_on`) is a success, said as the stored copy."""
    calls = []
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_hint", lambda *_: None)
    monkeypatch.setattr(amdx.time, "sleep", lambda *_: None)

    def _http(method, base, path, **k):
        calls.append((path, dict(k.get("headers") or {}), k.get("data_bytes")))
        if len(calls) == 1:
            return 0, {}                                   # the first attempt: no answer (a client-side timeout)
        sha = hashlib.sha256(k.get("data_bytes")).hexdigest()
        return 200, {"collection": "col-lib-sid1-asis", "session": "lib-sid1-asis", "version": "v0.0.1",
                     "as_is": True, "sha256": sha, "bytes": len(k.get("data_bytes")), "likely_secrets": {},
                     "kept_versions": 5, "deletes_on": "2026-12-22"}   # the server's replay of the stored push
    monkeypatch.setattr(amdx, "_http", _http)
    assert amdx.cmd_push(_args(_file(tmp_path))) == 0
    cap = capsys.readouterr()
    assert len(calls) == 2
    (p1, h1, b1), (p2, h2, b2) = calls
    assert h1["Idempotency-Key"] and h1["Idempotency-Key"] == h2["Idempotency-Key"]          # one logical push
    assert "store=as_is" in p1 and p1 == p2 and b1 == b2 == BODY                             # same mode, same bytes
    assert "retrying the same push" in cap.err
    sha = hashlib.sha256(BODY).hexdigest()
    assert f"stored as is, not scrubbed: byte-identical to your file (sha256 {sha})" in cap.err
    assert "this copy is deleted on 2026-12-22 unless you push or fetch it again" in cap.err
