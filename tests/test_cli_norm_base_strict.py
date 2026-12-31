"""Strict `_norm_base` validation across `mesh pair --base`, `A4SX_BASE`, and `cell deploy`."""
from __future__ import annotations

from tests._builders import load_python_module
import pathlib
import ast
import inspect
import sys
import types

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "amdx.py"

amdx = load_python_module(CLI, "amdx_norm_base_strict", cache=False)


def _via_mesh_pair(monkeypatch, raw_base: str) -> tuple[str, str]:
    """Run `cmd_mesh_pair` with `A4SX_BASE=raw_base`; return ('ok', resolved_base) or ('exit', message)."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    if "\x00" in raw_base:
        # POSIX os.environ rejects NUL bytes; pass via _MESH_BASE_ARG (same _mesh_reg_base -> _norm_base path).
        monkeypatch.setattr(amdx, "_MESH_BASE_ARG", raw_base)
    else:
        monkeypatch.setenv("A4SX_BASE", raw_base)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": amdx.DEFAULT_BASE})
    seen: list[str] = []
    monkeypatch.setattr(amdx, "_cmd_mesh_pair", lambda _a: (seen.append(amdx._mesh_reg_base()), 0)[1])
    try:
        amdx.cmd_mesh_pair(types.SimpleNamespace())
    except SystemExit as exc:
        return "exit", str(exc.code)
    return "ok", seen[0]


def _via_cell_deploy(monkeypatch, tmp_path, raw_base: str) -> tuple[str, str]:
    """Run `cmd_cell_deploy` with `A4SX_BASE=raw_base`; return ('ok', resolved_base) or ('exit', message).
    Stubs out prereqs and stops inside `_deploy_preview` before any network call."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    if raw_base:
        if "\x00" in raw_base:
            # POSIX os.environ rejects NUL bytes; pass via _MESH_BASE_ARG (same _mesh_reg_base -> _norm_base path).
            monkeypatch.setattr(amdx, "_MESH_BASE_ARG", raw_base)
        else:
            monkeypatch.setenv("A4SX_BASE", raw_base)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": amdx.DEFAULT_BASE})
    monkeypatch.setattr(amdx, "_deploy_not_elevated", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_machine", lambda: "AMD64")
    monkeypatch.setattr(amdx, "_deploy_pin_state_home", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_read_token", lambda _a: bytearray(b"a4sx_prov_tok"))
    monkeypatch.setattr(amdx, "_deploy_target", lambda *a, **k: {"account": "acct", "home": str(tmp_path), "state_dir": str(tmp_path)})
    monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda _t, _n: str(tmp_path / "nonexistent-cell"))
    monkeypatch.setattr(amdx, "_load_config", lambda *a, **k: {})
    monkeypatch.setattr(amdx, "_deploy_keyring_refs", lambda *a, **k: [])
    # Windows: the deployed cell's ipc-proxy opens its socket below this, so deploy asks whether it fits; pytest's own
    # tmp is too long for a socket. Only read here: the run stops at the preview
    monkeypatch.setenv("LOCALAPPDATA", "C:\\Users\\u\\AppData\\Local")
    monkeypatch.setattr(amdx, "_deploy_kept_credentials", lambda *a, **k: ())
    seen: list[str] = []

    class _Stop(Exception):
        pass

    def _stop_preview(base: str, _code: str):
        seen.append(base)
        raise _Stop()

    monkeypatch.setattr(amdx, "_deploy_preview", _stop_preview)
    ns = types.SimpleNamespace(
        code="-",
        base=raw_base if (raw_base and "\x00" in raw_base) else None,
        preset=amdx.DEPLOY_PRESET,
        consent=["reduced-isolation", "any-command"],
        name="cell-a",
        profile=None,
        install_git=False,
    )
    try:
        amdx.cmd_cell_deploy(ns)
    except _Stop:
        return "ok", seen[0]
    except SystemExit as exc:
        return "exit", str(exc.code)
    raise AssertionError("cmd_cell_deploy neither stopped at preview nor exited")


ACCEPTED_CASES = [
    ("session-exchange.com", "session-exchange.com"),
    ("https://session-exchange.com", "session-exchange.com"),
    ("https://session-exchange.com/", "session-exchange.com"),
    ("https://session-exchange.com/some/path", "session-exchange.com"),
    ("https://session-exchange.com/a/b/", "session-exchange.com"),
    ("http://staging.example.com/p@q", "staging.example.com"),
    ("HTTPS://Host.Example:8443/path", "Host.Example:8443"),
    ("  staging.example.com  ", "staging.example.com"),
    ("//staging.example.com/x", "staging.example.com"),
    ("localhost:1", "localhost:1"),
    ("localhost:8080", "localhost:8080"),
    ("localhost:65535", "localhost:65535"),
    ("http://127.0.0.1:9000/", "127.0.0.1:9000"),
    ("[::1]", "[::1]"),
    ("[::1]:8443", "[::1]:8443"),
    ("https://[::1]/", "[::1]"),
    ("[2001:db8::1]", "[2001:db8::1]"),
    ("[2001:db8::1]:443", "[2001:db8::1]:443"),
    ("xn--mnchen-3ya.example", "xn--mnchen-3ya.example"),
    ("example.com.", "example.com."),
    ("collector_1:8080", "collector_1:8080"),
    ("my_host.lan", "my_host.lan"),
    ("https://collector_1:8080/path", "collector_1:8080"),
    ("", amdx.DEFAULT_BASE),
]

REFUSED_CASES = [
    # Existing no_host refusals
    ("https://", "no_host", None),
    ("http://", "no_host", None),
    ("https:///", "no_host", None),
    ("/", "no_host", None),
    ("  //  ", "no_host", None),
    (":8080", "no_host", ":8080"),
    (":99999", "no_host", ":99999"),
    # Existing userinfo refusals
    ("https://user:s3cr3t@evil.example", "userinfo", "s3cr3t"),
    ("localhost:@evil.example", "userinfo", "evil.example"),
    ("tok_secret@staging.example.com", "userinfo", "tok_secret"),
    # New: `?` and `#` (query or fragment)
    ("https://h.example?", "bad_host", "h.example"),
    ("https://h.example?q=secret_query_val", "bad_host", "secret_query_val"),
    ("https://h.example/path?q=secret_query_val", "bad_host", "secret_query_val"),
    ("https://h.example#", "bad_host", "h.example"),
    ("https://h.example#secret_frag", "bad_host", "secret_frag"),
    ("https://h.example/path#secret_frag", "bad_host", "secret_frag"),
    ("h.example?x=secret_q", "bad_host", "secret_q"),
    ("h.example#secret_f", "bad_host", "secret_f"),
    # New: backslashes
    ("evil\\host.example", "bad_host", "evil\\host"),
    ("https://h.example\\secret_bs", "bad_host", "secret_bs"),
    ("https://h.example/foo\\secret_bs", "bad_host", "secret_bs"),
    # New: internal whitespace and control characters
    ("h.example secret_space", "bad_host", "secret_space"),
    ("https://h .example/secret_sp", "bad_host", "secret_sp"),
    ("https://h.example/a secret_sp", "bad_host", "secret_sp"),
    ("h.example\tsecret_tab", "bad_host", "secret_tab"),
    ("h.example\nX-Inject: secret_nl", "bad_host", "secret_nl"),
    ("h.example\rsecret_cr", "bad_host", "secret_cr"),
    ("h.example\x07secret_bel", "bad_host", "secret_bel"),
    ("h.example\x00secret_nul", "bad_host", "secret_nul"),
    # New: ports 0, >65535, empty, non-numeric, signed, non-ASCII digits
    ("h.example:0", "bad_host", "h.example"),
    ("h.example:0000", "bad_host", "h.example"),
    ("h.example:65536", "bad_host", "65536"),
    ("h.example:99999", "bad_host", "99999"),
    ("[::1]:0", "bad_host", "[::1]:0"),
    ("[::1]:65536", "bad_host", "65536"),
    ("h.example:", "bad_host", "h.example"),
    ("[::1]:", "bad_host", "[::1]:"),
    ("h.example:abc_port", "bad_host", "abc_port"),
    ("h.example:-80", "bad_host", "h.example"),
    ("h.example:+80", "bad_host", "h.example"),
    ("h.example:\u00b2", "bad_host", "h.example"),
    # New: non-ASCII hosts (IDN and homographs refused)
    ("münchen.example", "bad_host", "münchen"),
    ("https://sessi\u043en-exchange.com", "bad_host", "sessi\u043en"),
    ("пример.рф", "bad_host", "пример"),
    # New: colons left over in the host (multiple colons, unbracketed IPv6, bogus schemes)
    ("a:b:c", "bad_host", "a:b:c"),
    ("h.example:80:90", "bad_host", "h.example"),
    ("localhost::80", "bad_host", "localhost::80"),
    ("2001:db8::1", "bad_host", "2001:db8"),
    ("::1", "bad_host", "::1"),
    ("javascript:alert(1)", "bad_host", "javascript"),
    ("http:evil.example", "bad_host", "evil.example"),
    # New: unsupported schemes and malformed brackets / host chars
    ("ftp://secret.example", "bad_host", "secret.example"),
    ("://secret.example", "bad_host", "secret.example"),
    ("[::1", "bad_host", "[::1"),
    ("::1]", "bad_host", "::1]"),
    ("[]", "bad_host", "[]"),
    ("[not-ipv6]", "bad_host", "not-ipv6"),
    ("[127.0.0.1]", "bad_host", "127.0.0.1"),
    ("[::1]extra_tok", "bad_host", "extra_tok"),
    ("bad..host.example", "bad_host", "bad..host"),
    (".leading-dot.example", "bad_host", "leading-dot"),
    ("-leading-dash.example", "bad_host", "leading-dash"),
    ("trailing-dash-", "bad_host", "trailing-dash"),
]


@pytest.mark.parametrize("raw,want", ACCEPTED_CASES)
def test_accepted_table_identical_across_norm_base_mesh_pair_and_deploy(monkeypatch, tmp_path, raw, want):
    assert amdx._norm_base(raw) == want
    assert _via_mesh_pair(monkeypatch, raw) == ("ok", want)
    assert _via_cell_deploy(monkeypatch, tmp_path, raw) == ("ok", want)


@pytest.mark.parametrize("raw,why,secret", REFUSED_CASES)
def test_refused_table_identical_across_norm_base_mesh_pair_and_deploy_and_never_echoes(monkeypatch, tmp_path, raw, why, secret):
    host, got_why = amdx._base_host(raw)
    assert got_why == why, f"raw={raw!r}: got ({host!r}, {got_why!r}), want why={why!r}"

    with pytest.raises(SystemExit) as e_direct:
        amdx._norm_base(raw)
    msg_direct = str(e_direct.value.code)

    res_pair = _via_mesh_pair(monkeypatch, raw)
    res_deploy = _via_cell_deploy(monkeypatch, tmp_path, raw)
    assert res_pair == ("exit", msg_direct), f"mesh pair differed for {raw!r}: {res_pair}"
    assert res_deploy == ("exit", msg_direct), f"cell deploy differed for {raw!r}: {res_deploy}"

    # Refused value (and any secret sentinel inside it) is NEVER echoed.
    if secret is not None:
        assert secret not in msg_direct, f"secret {secret!r} echoed in {msg_direct!r}"
        assert raw.strip() not in msg_direct, f"raw {raw!r} echoed in {msg_direct!r}"

    # Saved-file refusal also never echoes the value.
    with pytest.raises(SystemExit) as e_saved:
        amdx._norm_base(raw, saved_in="/tmp/amdx.json")
    msg_saved = str(e_saved.value.code)
    assert "/tmp/amdx.json" in msg_saved
    if secret is not None:
        assert secret not in msg_saved
        assert raw.strip() not in msg_saved


def test_whitespace_only_base_defaults_to_apex():
    assert amdx._norm_base("   ") == amdx.DEFAULT_BASE


@pytest.mark.parametrize("raw,want", [
    ("collector_1:8080", "collector_1:8080"),
    ("my_host.lan", "my_host.lan"),
    ("https://staging.example.com/path", "staging.example.com"),
    ("[::1]:8443", "[::1]:8443"),
])
def test_update_base_accepts_valid_and_underscore_hosts(monkeypatch, raw, want):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    assert amdx._update_base(types.SimpleNamespace(base=raw)) == (want, "--base")
    monkeypatch.setenv("A4SX_BASE", raw)
    assert amdx._update_base(types.SimpleNamespace(base=None)) == (want, "A4SX_BASE")


@pytest.mark.parametrize("raw,why,secret", [
    ("https://", "no_host", None),
    ("https://user:s3cr3t@evil.example", "userinfo", "s3cr3t"),
    ("h?secret_q", "bad_host", "secret_q"),
    ("https://h.example/p#secret_frag", "bad_host", "secret_frag"),
    ("https://h.example\\secret_bs", "bad_host", "secret_bs"),
    ("h.example secret_sp", "bad_host", "secret_sp"),
    ("localhost:0", "bad_host", "localhost:0"),
    ("localhost:65536", "bad_host", "65536"),
    ("münchen.example", "bad_host", "münchen"),
    ("a:b:c", "bad_host", "a:b:c"),
    ("ftp://secret.example", "bad_host", "secret.example"),
])
def test_update_refuses_every_bad_base_class_cleanly_without_traceback_or_echo(monkeypatch, raw, why, secret):
    """Blocker regression: `a4sx update` via --base or A4SX_BASE exits cleanly
    (never KeyError) for no_host, userinfo, and bad_host, and never echoes the refused value."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)

    # 1. Via --base flag
    with pytest.raises(SystemExit) as e_flag:
        amdx._update_base(types.SimpleNamespace(base=raw))
    msg_flag = str(e_flag.value.code)
    assert msg_flag.startswith("update failed: --base ")
    assert amdx.BASE_PROBLEM[why] in msg_flag
    if secret is not None:
        assert secret not in msg_flag and raw.strip() not in msg_flag

    # 2. Via A4SX_BASE env
    monkeypatch.setenv("A4SX_BASE", raw)
    with pytest.raises(SystemExit) as e_env:
        amdx._update_base(types.SimpleNamespace(base=None))
    msg_env = str(e_env.value.code)
    assert msg_env.startswith("update failed: A4SX_BASE ")
    assert amdx.BASE_PROBLEM[why] in msg_env
    if secret is not None:
        assert secret not in msg_env and raw.strip() not in msg_env

    # 3. _update_notice_base returns None (never crashes or falls back)
    assert amdx._update_notice_base() is None


@pytest.mark.parametrize("raw,why,secret", [
    ("https://", "no_host", None),
    ("https://user:s3cr3t@evil.example", "userinfo", "s3cr3t"),
    ("h?secret_q", "bad_host", "secret_q"),
    ("localhost:0", "bad_host", "localhost:0"),
    ("münchen.example", "bad_host", "münchen"),
])
def test_main_update_command_refuses_bad_base_without_http_or_echo(monkeypatch, raw, why, secret):
    """End-to-end `a4sx update` (via main) refuses every bad base class cleanly with no network call."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    http_calls = []
    monkeypatch.setattr(amdx, "_http", lambda *a, **kw: http_calls.append((a, kw)))

    monkeypatch.setattr(sys, "argv", ["a4sx", "update", "--base", raw])
    with pytest.raises(SystemExit) as e_flag:
        amdx.main()
    msg_flag = str(e_flag.value.code)
    assert msg_flag.startswith("update failed: --base ")
    assert amdx.BASE_PROBLEM[why] in msg_flag
    if secret is not None:
        assert secret not in msg_flag and raw.strip() not in msg_flag
    assert not http_calls

    monkeypatch.setenv("A4SX_BASE", raw)
    monkeypatch.setattr(sys, "argv", ["a4sx", "update"])
    with pytest.raises(SystemExit) as e_env:
        amdx.main()
    msg_env = str(e_env.value.code)
    assert msg_env.startswith("update failed: A4SX_BASE ")
    assert amdx.BASE_PROBLEM[why] in msg_env
    if secret is not None:
        assert secret not in msg_env and raw.strip() not in msg_env
    assert not http_calls


def test_every_base_host_reason_has_a_base_problem_entry():
    """Every refusal reason `_base_host` can return has a matching `BASE_PROBLEM` entry."""
    src = inspect.getsource(amdx._base_host)
    tree = ast.parse(src)
    reasons: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple) and len(node.value.elts) == 2:
            elt = node.value.elts[1]
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                reasons.add(elt.value)
    assert reasons == {"no_host", "userinfo", "bad_host"}
    assert reasons <= set(amdx.BASE_PROBLEM)
    for raw, _want_why, _secret in REFUSED_CASES:
        _host, why = amdx._base_host(raw)
        assert why in amdx.BASE_PROBLEM, f"missing BASE_PROBLEM entry for {why!r} from {raw!r}"


@pytest.mark.parametrize("raw,why", [
    ("https://", "no_host"),
    ("https://user:s3cr3t@evil.example", "userinfo"),
    ("h?secret_q", "bad_host"),
])
def test_update_base_env_platform_hints_windows_and_posix(monkeypatch, raw, why):
    """`_update_base` picks PowerShell hints on Windows (`pf_win()`) and POSIX hints elsewhere."""
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    monkeypatch.setenv("A4SX_BASE", raw)

    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    with pytest.raises(SystemExit) as e_posix:
        amdx._update_base(types.SimpleNamespace(base=None))
    msg_posix = str(e_posix.value.code)
    assert "`export A4SX_BASE=<host>`" in msg_posix
    assert "run `env -u A4SX_BASE a4sx update`" in msg_posix
    assert "Remove-Item" not in msg_posix
    assert amdx.BASE_PROBLEM[why] in msg_posix

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as e_win:
        amdx._update_base(types.SimpleNamespace(base=None))
    msg_win = str(e_win.value.code)
    assert "`$env:A4SX_BASE = '<host>'`" in msg_win
    assert "run `Remove-Item Env:A4SX_BASE; a4sx update`" in msg_win
    assert "export " not in msg_win
    assert "env -u" not in msg_win
    assert amdx.BASE_PROBLEM[why] in msg_win
    want_fix = "give a valid host" if why == "bad_host" else "give the host alone"
    assert want_fix in msg_posix and want_fix in msg_win
    assert "run run" not in msg_posix and "run run" not in msg_win
