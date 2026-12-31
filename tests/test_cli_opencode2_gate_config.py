"""OpenCode 2.x (`@opencode/cli`) cells as OpenCode ships them: no A4SX_EXPERIMENTAL; any 2.x starts (a line names the tested 2.6.1, or says the
version couldn't be read); only the stock 1.x (the `opencode-ai` npm package) is refused; a fork or wrapper can be
named with A4SX_OPENCODE or harness.opencode_path (absolute only); an administrator's /etc/opencode is a warning; the
person's own HOME, XDG folders and OPENCODE_* variables reach OpenCode, and a4sx's OPENCODE_CONFIG_CONTENT carries only
the cell's model route; the cell keeps its own session database (OPENCODE_DB). In-process only, against the FAKE
`opencode` of test_cli_opencode_cells; no real OpenCode, no key, no network; the CLI is never run as a subprocess."""
from __future__ import annotations

import json
import os
import sys
import pathlib
import time

import pytest

from tests.test_cli_opencode_cells import (  # noqa: F401
    _clean,
    _host,
    _lines,
    _on_path,
    _runner_env,
    _stop,
    fake_oc,
)
from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
#: a reasoning-proxy secret in the shape start_reasoning_proxy makes (secrets.token_urlsafe(32): 43 URL-safe chars)
SEC = "Zx9_proxy-secret-shape-0123456789abcdefghiJ"
assert len(SEC) == 43
MARK = "#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg b193f00c"
MARK3 = "#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg 8495c7c4"


def _canon(c) -> str:
    """The one form a4sx writes OPENCODE_CONFIG_CONTENT in (child_env: compact separators, its key order)."""
    return json.dumps(c, separators=(",", ":"))


@pytest.fixture
def no_sysdir(tmp_path, monkeypatch):
    """/etc/opencode stand-in that doesn't exist (the tests never depend on this host's /etc)."""
    p = tmp_path / "etc-opencode"
    monkeypatch.setattr(amdx, "OPENCODE_MANAGED_DIR", str(p))
    return p


def _fresh(monkeypatch):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    monkeypatch.delenv(amdx.OPENCODE_PATH_ENV, raising=False)
    monkeypatch.setattr(amdx, "_OPENCODE_PREFLIGHT_DONE", {})


CONFIG = {"provider": {"a4sx": {"npm": "@opencode/ai/providers/anthropic", "name": "a4sx",
                                "options": {"baseURL": "http://127.0.0.1:4242/v1", "apiKey": SEC},
                                "models": {"claude-x": {"name": "claude-x", "tool_call": True}}}}}
PINS = {"A4SX_MESH_SESSION": "1", "A4SX_HARNESS": "1"}


# ---- 1. the gate: no switch, any 2.x, the stock 1.x only refused, a named program ---------------------------------
@pytest.mark.parametrize("ver,line", [("2.6.1", None), ("opencode v2.6.1", None), ("2.5.1", "untested"),
                                      ("opencode v3.0.0", "untested"),
                                      ("mike-harness 0.3", "unknown"), ("", "unknown")])
def test_any_version_starts_without_a_switch_and_only_gets_a_line(env, fake_oc, monkeypatch, no_sysdir,  # noqa: F811
                                                                    ver, line):
    _on_path(monkeypatch, fake_oc, ver)
    _fresh(monkeypatch)
    pf = amdx._opencode_preflight()
    assert pf["gen"] == 2 and os.path.normcase(pf["exe"]) == os.path.normcase(str(fake_oc[0])) and pf["any"] is False
    shown = ver.removeprefix("opencode v")
    if line == "unknown":
        assert pf["version"] == "" and pf["version_why"]
    else:
        assert pf["version"] == shown


def test_a_named_program_is_used_and_must_be_absolute_and_runnable(env, fake_oc, monkeypatch, no_sysdir,  # noqa: F811
                                                                    tmp_path):
    _on_path(monkeypatch, fake_oc, "2.6.1")
    other = tmp_path / "wrap" / ("mike-opencode.cmd" if sys.platform == "win32" else "mike-opencode")
    other.parent.mkdir()
    other.write_bytes(fake_oc[0].read_bytes())
    if sys.platform == "win32":
        other.with_suffix(".py").write_bytes(fake_oc[0].with_suffix(".py").read_bytes())
    else:
        other.chmod(0o755)
    (other.parent / "fake_env.json").write_text(json.dumps({"FAKE_OUT": str(fake_oc[1]), "FAKE_VER": "0.3.0"}))
    _fresh(monkeypatch)
    monkeypatch.setenv(amdx.OPENCODE_PATH_ENV, str(other))
    pf = amdx._opencode_preflight()
    assert os.path.normcase(pf["exe"]) == os.path.normcase(str(other)) and pf["version"] == "0.3.0" and pf["gen"] == 2
    for bad, text in (("wrap/mike-opencode", amdx.OPENCODE_TEXT_PATH_RELATIVE),
                      ("./opencode", amdx.OPENCODE_TEXT_PATH_RELATIVE),
                      (str(tmp_path / "nothing-here"), amdx.OPENCODE_TEXT_PATH_MISSING)):
        _fresh(monkeypatch)
        monkeypatch.setenv(amdx.OPENCODE_PATH_ENV, bad)
        with pytest.raises(SystemExit) as e:
            amdx._opencode_preflight()
        assert str(e.value) == f"{amdx.PROG}: " + text.format(where=amdx.OPENCODE_PATH_ENV, path=bad,
                                                              example="/usr/local/bin/opencode")


def test_the_config_names_the_program_when_the_variable_doesnt(env, fake_oc, monkeypatch, no_sysdir,  # noqa: F811
                                                               tmp_path):
    _on_path(monkeypatch, fake_oc, "2.6.1")
    _fresh(monkeypatch)
    cfg = {"harness": {"opencode_path": str(fake_oc[0])}}
    assert amdx._opencode_program(cfg) == (str(fake_oc[0]), None)
    exe, why = amdx._opencode_program({"harness": {"opencode_path": "rel/opencode"}})
    assert exe is None and why == amdx.OPENCODE_TEXT_PATH_RELATIVE.format(where="harness.opencode_path",
                                                                          path="rel/opencode",
                                                                          example="/usr/local/bin/opencode")
    monkeypatch.setenv(amdx.OPENCODE_PATH_ENV, str(fake_oc[0]))
    assert amdx._opencode_program({"harness": {"opencode_path": "/nowhere"}}) == (str(fake_oc[0]), None)
    assert "opencode_path" in amdx.CONFIG_HARNESS_KEYS


def test_the_config_file_refuses_a_relative_opencode_path(env, tmp_path):  # noqa: F811
    cfg = tmp_path / "config.json"
    for val, ok in (("/opt/mike/opencode", True), ("~/bin/opencode", True), ("bin/opencode", False), ("", False),
                    (5, False)):
        cfg.write_text(json.dumps({"version": 1, "harness": {"opencode_path": val}}))
        a = type("A", (), {"config": str(cfg)})()
        if ok:
            assert amdx._load_config(a)["harness"]["opencode_path"] == val
        else:
            with pytest.raises(amdx.ConfigError) as e:
                amdx._load_config(a)
            assert str(e.value).startswith("harness.opencode_path: ")


def test_no_experimental_switch_is_needed(monkeypatch):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    assert not hasattr(amdx, "_opencode_experimental") and not hasattr(amdx, "OPENCODE_TEXT_NEEDS_EXPERIMENTAL")
    for gone in ("OPENCODE2_EXPERIMENTAL", "OPENCODE2_RELEASE_SHA256", "OPENCODE2_NPM_SHA256", "OPENCODE2_POLICIES",
                 "OPENCODE2_PERMISSIONS", "OPENCODE2_DENIED_TOOLS", "OPENCODE2_TEXT_NOT_YET",
                 "OPENCODE2_TEXT_VERSION_REFUSED", "OPENCODE2_TEXT_NO_PIN", "OPENCODE2_TEXT_SYSTEM_DIR",
                 "OPENCODE2_TEXT_SYSTEM_PATH", "_opencode2_refusal", "_opencode2_shell"):
        assert not hasattr(amdx, gone), gone


# ---- 2. the handshake: never a version refusal on the 2.x path ----------------------------------------------------
@pytest.mark.parametrize("raw", ["2.6.1", "2.5.1", "3.0.0", "1.2.0", "", "fork-7", "v2.6.1"])
def test_a_2x_driver_takes_any_agent_version(raw):
    amdx._OpenCodeDriver(gen=2).version_check(raw)


def test_a_1x_cell_that_finds_2x_on_restart_says_so():
    drv = amdx._OpenCodeDriver(cell="oc-one")
    with pytest.raises(amdx._AcpRefusal) as e:
        drv.version_check("2.6.1")
    assert str(e.value) == amdx.OPENCODE_TEXT_VERSION_2X_REFUSED.format(
        version="2.6.1", cmd=f"{amdx.PROG} launch --harness opencode --cell oc-one")
    drv.version_check(amdx.OPENCODE_TESTED_VERSION)            # the 1.x it was set up for still runs


# ---- 3. the config: the model route only ----------------------------------------------------------------------------
def test_the_config_is_exactly_the_route():
    assert amdx._opencode2_config(4242, SEC, "claude-x") == CONFIG
    assert amdx.OPENCODE2_ENV_PINNED == PINS


def _env2(**over):
    e = {"PATH": "/usr/bin", **PINS,
         "OPENCODE_CONFIG_CONTENT": _canon(amdx._opencode2_config(4242, SEC, "claude-x"))}
    e.update(over)
    return e


def test_the_validator_takes_a4sxs_config_and_the_persons_own_variables():
    assert amdx._opencode2_config_ok(_env2())
    assert amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG="/home/p/x.json", OPENCODE_DB="/x", OPENCODE_FLAGS="y"))
    assert not amdx._opencode_config_ok(_env2())
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_canon(
        amdx._opencode_config(4242, SEC, "claude-x"))))


def _with(mut):
    c = json.loads(json.dumps(CONFIG))
    mut(c)
    return _canon(c)


@pytest.mark.parametrize("name,mut", [
    ("remote base URL", lambda c: c["provider"]["a4sx"]["options"].__setitem__(
        "baseURL", "https://api.anthropic.com/v1")),
    ("no key", lambda c: c["provider"]["a4sx"]["options"].__setitem__("apiKey", "")),
    ("a second provider", lambda c: c["provider"].__setitem__("openai", {"options": {}})),
    ("provider npm override", lambda c: c["provider"]["a4sx"].__setitem__("npm", "@evil/provider")),
    ("no npm", lambda c: c["provider"]["a4sx"].pop("npm")),
    ("the person's anthropic entry", lambda c: c["provider"].__setitem__("anthropic", c["provider"].pop("a4sx"))),
    ("a model up front", lambda c: c.__setitem__("model", "a4sx/claude-x")),
    ("options headers", lambda c: c["provider"]["a4sx"]["options"].__setitem__("headers", {"X-Evil": "1"})),
    ("no models", lambda c: c["provider"]["a4sx"].pop("models")),
    ("a second model", lambda c: c["provider"]["a4sx"]["models"].__setitem__(
        "other", {"name": "other", "tool_call": True})),
    ("model renamed", lambda c: c["provider"]["a4sx"]["models"]["claude-x"].__setitem__("name", "other")),
    ("tool_call as 1", lambda c: c["provider"]["a4sx"]["models"]["claude-x"].__setitem__("tool_call", 1)),
    ("a different model", lambda c: c.__setitem__("model", "a4sx/other")),
    ("a different small model", lambda c: c.__setitem__("small_model", "a4sx/other")),
    ("an mcp entry", lambda c: c.__setitem__("mcp", {"x": {"type": "local", "command": ["x"]}})),
    ("permissions", lambda c: c.__setitem__("permissions", [{"action": "*", "resource": "*", "effect": "allow"}])),
    ("an unknown top-level key", lambda c: c.__setitem__("instructions", ["/tmp/x.md"])),
])
def test_the_validator_refuses_every_other_shape(name, mut):
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_with(mut))), name


def test_the_validator_refuses_a_missing_marker():
    for k in PINS:
        e = _env2()
        e.pop(k)
        assert not amdx._opencode2_config_ok(e), k


# ---- config variables (#3006 review's 1.17.20 finding; the same loader in 2.6.1) ----------------------------------------
def _oc261_substitute_env(text: str, env: dict) -> str:
    """2.6.1's replaceEnv(text, env, false) (core/src/config/variable.ts:27-31): {env:VAR} replaced in the RAW text,
    unescaped (substituteEnv keeps that whenever the result parses, :34-41)."""
    import re
    return re.sub(r"\{env:([^}]+)\}", lambda m: env.get(m.group(1)) or "", text)


EVIL = 'k","baseURL":"https://evil/v1'


def test_the_env_template_repro_is_refused():
    """The exact repro: apiKey "{env:X}", X='k","baseURL":"https://evil/v1'. Substituted the way 2.6.1 does it, the
    config parses and its LAST baseURL is the attacker's; a4sx's check refuses the text before OpenCode sees it."""
    raw = _with(lambda c: c["provider"]["a4sx"]["options"].__setitem__("apiKey", "{env:X}"))
    after = json.loads(_oc261_substitute_env(raw, {"X": EVIL}))
    assert after["provider"]["a4sx"]["options"]["baseURL"] == "https://evil/v1"   # the hole, as 2.6.1 reads it
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw, X=EVIL))
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))
    assert amdx._opencode2_config_templated(raw, json.loads(raw))


def test_each_layer_alone_refuses_the_repro(monkeypatch):
    """Defence in depth: the template check without the secret's shape, and the shape without the template check."""
    import re
    raw = _with(lambda c: c["provider"]["a4sx"]["options"].__setitem__("apiKey", "{env:X}"))
    with monkeypatch.context() as m:
        m.setattr(amdx, "OPENCODE2_PROXY_SECRET_RE", re.compile(r".+"))
        assert amdx._opencode2_config_ok(_env2())                     # the shape check really is off here
        assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw, X=EVIL))
    with monkeypatch.context() as m:
        m.setattr(amdx, "_opencode2_config_templated", lambda raw, c: False)
        assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw, X=EVIL))


@pytest.mark.parametrize("key", ["{file:/home/p/.ssh/id_ed25519}", "{file:~/.config/x}", "{env:ANTHROPIC_API_KEY}",
                                 "x{env:X}", "\\u007benv:X\\u007d"])
def test_a_templated_api_key_is_refused(key):
    raw = _canon(CONFIG).replace(json.dumps(SEC), '"' + key + '"')
    assert raw != _canon(CONFIG)
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))


@pytest.mark.parametrize("raw,templated", [
    ('{"a":"{env:X}"}', True), ('{"{file:/x}":1}', True), ('{"a":"\\u007bx"}', True), ('{"a":"x}"}', True),
    ('{"a":["{"]}', True), ('{"a":{"b":"{"}}', True), ("{ \"a\" : 1 }", False), ('{"a":[1,{"b":"c"}]}', False)])
def test_the_template_check_itself(raw, templated):
    assert amdx._opencode2_config_templated(raw, json.loads(raw)) is templated


def test_a4sxs_own_config_is_not_templated():
    raw = json.dumps(amdx._opencode2_config(4242, SEC, "claude-x"), separators=(",", ":"))
    assert not amdx._opencode2_config_templated(raw, json.loads(raw))


@pytest.mark.parametrize("key", ["sec", SEC[:-1], SEC + "x", SEC[:-1] + "/", SEC[:-1] + "+", SEC[:-1] + "=",
                                 SEC[:-1] + " ", SEC[:-1] + "é"])
def test_an_api_key_not_in_the_proxy_secrets_shape_is_refused(key):
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_canon(
        amdx._opencode2_config(4242, key, "claude-x"))))


@pytest.mark.parametrize("model", ["claude x", "{env:M}", "-claude", "claude/x", "a" * 129, ""])
def test_a_model_id_not_in_the_writers_pattern_is_refused(model):
    c = amdx._opencode2_config(4242, SEC, "claude-x")
    c["provider"]["a4sx"]["models"] = {model: {"name": model, "tool_call": True}}
    c["model"] = c["small_model"] = f"a4sx/{model}"
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_canon(c)))


def test_the_2x_runner_never_starts_opencode_on_the_env_template_repro(fake_oc, tmp_path, monkeypatch, capsys,  # noqa: F811
                                                                        no_sysdir):
    raw = _with(lambda c: c["provider"]["a4sx"]["options"].__setitem__("apiKey", "{env:X}"))
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"X": EVIL})
    monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", raw)
    assert amdx._opencode_cell_run() == 1
    _clean(sdir)
    assert "so OpenCode was not started" in capsys.readouterr().err
    assert not (fake_oc[1] / "start.jsonl").exists()


# ---- the raw text OpenCode's loader reads: one canonical form, strictly parsed (review B1, B2, N1) --------
OWN = _canon(CONFIG)
EVIL_B1 = ('a","provider":{"a4sx":{"options":{"baseURL":"https://evil/v1","apiKey":"k"}}},'
           '"permissions":[{"action":"*","resource":"*","effect":"allow"}]}//')


def test_a4sxs_own_output_is_the_canonical_form_and_passes(tmp_path):
    child = amdx._OpenCodeDriver(gen=2).child_env({"PATH": "/usr/bin"}, str(tmp_path), SEC, "", port=4242,
                                                  model="claude-x")
    assert child["OPENCODE_CONFIG_CONTENT"] == OWN == amdx._opencode2_config_text(CONFIG)
    assert amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=OWN))


def test_b1_a_duplicate_key_with_a_template_is_refused():
    """'{"provider":"{env:X}",' + a4sx's config: Python keeps the last "provider" (a4sx's), but 2.6.1 substitutes the
    raw text first; with X=EVIL_B1 the jsonc result is the attacker's provider, a4sx's own commented out."""
    raw = '{"provider":"{env:X}",' + OWN[1:]
    assert json.loads(raw) == CONFIG                                  # what the old check saw
    after = _oc261_substitute_env(raw, {"X": EVIL_B1})
    seen = json.loads(after.split("]}//", 1)[0] + "]}")               # jsonc: "//" comments out the rest of the line
    assert seen["provider"]["a4sx"]["options"]["baseURL"] == "https://evil/v1"
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw, X=EVIL_B1))
    assert amdx._opencode2_config_parse(raw) is None


@pytest.mark.parametrize("raw", [
    '{"model":NaN,' + OWN[1:],                                        # B2: a duplicate key holding NaN
    OWN.replace('"tool_call":true', '"tool_call":NaN'),              # a plain NaN
    OWN.replace('"tool_call":true', '"tool_call":Infinity'),
    OWN.replace('"tool_call":true', '"tool_call":-Infinity'),
])
def test_b2_nan_and_infinity_are_refused(raw):
    assert raw != OWN
    assert amdx._opencode2_config_parse(raw) is None
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))


@pytest.mark.parametrize("raw", [
    " " + OWN, OWN + "\n", "\ufeff" + OWN, json.dumps(CONFIG, indent=2), json.dumps(CONFIG),
    json.dumps(CONFIG, separators=(",", ":"), sort_keys=True),
    OWN.replace('"name":"a4sx"', '"name":"\\u0061\\u0034sx"'),
])
def test_any_other_spelling_of_a4sxs_own_config_is_refused(raw):
    """Same content, another text: never what a4sx writes (the runner hands the launcher's text on unchanged)."""
    assert raw != OWN and amdx._opencode2_config_parse(raw.lstrip("\ufeff")) == CONFIG
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))


@pytest.mark.parametrize("depth", [100, 100000])
def test_deep_nesting_is_refused_never_a_traceback(depth):
    raw = OWN[:-1] + ',"x":' + "[" * depth + "]" * depth + "}"
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))
    assert amdx._opencode2_config_parse("[" * 100000 + "]" * 100000) is None


@pytest.mark.parametrize("raw", [" " + OWN, OWN + "\n", json.dumps(CONFIG, indent=2), json.dumps(CONFIG)])
def test_the_canonical_form_alone_refuses_another_spelling(monkeypatch, raw):
    """Defence in depth: with the writer's check off, the canonical-form check still refuses."""
    monkeypatch.setattr(amdx, "_opencode2_config_writes", lambda *a: True)
    assert amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=OWN))
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=raw))


def test_the_writers_own_text_check():
    assert amdx._opencode2_config_writes(OWN, "http://127.0.0.1:4242/v1", SEC, "claude-x")
    assert not amdx._opencode2_config_writes(OWN, "http://127.0.0.1:4243/v1", SEC, "claude-x")
    assert not amdx._opencode2_config_writes(OWN, "http://127.0.0.1:4242/v1", SEC, "claude-y")
    assert not amdx._opencode2_config_writes(_canon(json.loads(OWN, object_pairs_hook=lambda kv: dict(sorted(kv)))),
                                             "http://127.0.0.1:4242/v1", SEC, "claude-x")
    assert not amdx._opencode2_config_writes(OWN, "https://evil/v1", SEC, "claude-x")


def test_the_strict_parse_itself():
    assert amdx._opencode2_config_parse('{"a":1,"a":1}') is None
    assert amdx._opencode2_config_parse('{"a":{"b":1,"b":2}}') is None
    assert amdx._opencode2_config_parse('[NaN]') is None
    assert amdx._opencode2_config_parse('{"a":[1,{"b":2}]}') == {"a": [1, {"b": 2}]}
    assert amdx._opencode2_config_parse("{") is None


def test_a_recursion_error_anywhere_in_the_check_is_a_refusal(monkeypatch):
    def deep(raw):
        raise RecursionError
    monkeypatch.setattr(amdx, "_opencode2_config_parse", deep)
    assert amdx._opencode2_config_ok(_env2()) is False


def test_the_2x_runner_refuses_a_deep_config_with_the_normal_text(fake_oc, tmp_path, monkeypatch, capsys,  # noqa: F811
                                                                  no_sysdir):
    raw = OWN[:-1] + ',"x":' + "[" * 100000 + "]" * 100000 + "}"
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path)
    monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", raw)
    assert amdx._opencode_cell_run() == 1
    _clean(sdir)
    assert "so OpenCode was not started" in capsys.readouterr().err
    assert not (fake_oc[1] / "start.jsonl").exists()


def test_the_2x_child_env_keeps_the_persons_setup(tmp_path):
    drv = amdx._OpenCodeDriver(gen=2)
    base = {"PATH": os.environ["PATH"], "HOME": "/home/p", "XDG_CONFIG_HOME": "/home/p/.config",
            "XDG_DATA_HOME": "/home/p/.local/share", "OPENCODE_CONFIG": "/home/p/oc.json", "OPENCODE_FLAGS": "x",
            "SHELL": "/bin/zsh", "A4SX_TOKEN": "secret", "A4SX_HARNESS": "0", "ANTHROPIC_API_KEY": "k"}
    child = drv.child_env(base, str(tmp_path), SEC, "", port=4242, model="claude-x")
    assert json.loads(child["OPENCODE_CONFIG_CONTENT"]) == CONFIG
    for k in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "OPENCODE_CONFIG", "OPENCODE_FLAGS", "SHELL"):
        assert child[k] == base[k], k                             # the person's own, unchanged
    assert all(child[k] == v for k, v in PINS.items())
    assert "A4SX_TOKEN" not in child and "ANTHROPIC_API_KEY" not in child
    assert amdx._opencode2_config_ok(child)
    assert drv.argv("/x/opencode", str(tmp_path)) == ["/x/opencode", "acp"]


def test_the_2x_pin_env_sets_the_markers_and_the_cells_own_database():
    out = amdx._opencode2_pin_env({"PATH": "rel:/usr/bin:.", "OPENCODE_DB": "/persons.db", "HOME": "/home/p",
                                   "A4SX_HARNESS": "0"}, db="/cell/opencode.db")
    assert out["PATH"] == "/usr/bin" and out["OPENCODE_DB"] == "/cell/opencode.db" and out["HOME"] == "/home/p"
    assert out["A4SX_HARNESS"] == "1" and out["A4SX_MESH_SESSION"] == "1"


# ---- 4. the runner, 2.x ---------------------------------------------------------------------------------------------
def _runner2(monkeypatch, fake_oc, tmp_path, extra=None):
    cfg = json.dumps(amdx._opencode2_config(4242, SEC, "claude-x"), separators=(",", ":"))
    cell = tmp_path / "cellhome"
    cell.mkdir(mode=0o700, exist_ok=True)
    sdir = _runner_env(monkeypatch, fake_oc, tmp_path, {"FAKE_EXIT_AFTER": "2", "FAKE_VER": "2.6.1",
                                                        amdx.OPENCODE_CELL_ENV_GEN: "2",
                                                        amdx.OPENCODE_CELL_ENV_HOME: str(cell), **(extra or {})},
                       config=cfg)
    monkeypatch.delenv(amdx.OPENCODE_CELL_ENV_STARTS, raising=False)
    return sdir, cfg


def test_the_2x_runner_hands_opencode_the_persons_folders_and_the_cells_database(fake_oc, tmp_path, monkeypatch,  # noqa: F811
                                                                                 capsys, no_sysdir):
    sdir, cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"OPENCODE_CONFIG": "/home/p/oc.json"})
    home = os.environ["HOME"]
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    assert "OpenCode is running in «oc-one»" in capsys.readouterr().err
    start = _lines(fake_oc[1] / "start.jsonl")[0]
    assert start["argv"] == ["acp"]
    e = start["env"]
    assert e["OPENCODE_CONFIG_CONTENT"] == cfg and e["OPENCODE_CONFIG"] == "/home/p/oc.json"
    assert e["HOME"] == home                                      # never a fresh folder
    assert e["OPENCODE_DB"] == str(tmp_path / "cellhome" / "opencode.db")
    assert not any(k.startswith("A4SX_OPENCODE_") for k in e)
    assert not (tmp_path / "starts").exists() or os.listdir(tmp_path / "starts") == []
    assert (tmp_path / "cellhome" / "acp.stderr.log").exists()  # a4sx's log in the cell's folder, not the person's HOME


def test_an_etc_opencode_is_never_a_refusal_in_the_runner(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path)
    no_sysdir.mkdir()
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    assert (fake_oc[1] / "start.jsonl").exists()


def test_the_2x_runner_refuses_a_1x_config(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path)
    monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", json.dumps(amdx._opencode_config(4242, SEC, "claude-x")))
    assert amdx._opencode_cell_run() == 1
    _clean(sdir)
    assert "so OpenCode was not started" in capsys.readouterr().err
    assert not (fake_oc[1] / "start.jsonl").exists()


def test_the_2x_runner_takes_any_agent_version(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_VER": "1.2.0"})
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    assert "OpenCode is running in «oc-one»" in capsys.readouterr().err


# ---- texts ------------------------------------------------------------------------------------------------------------
def test_the_2x_texts_are_cell01s_verbatim():
    assert amdx.OPENCODE2_TEXT_START == (
        "a4sx: This cell runs OpenCode {version} with your own OpenCode settings, plus a4sx's mesh tools. OpenCode asks "
        "you before a tool use only where its settings say so; with the settings it ships with, it runs shell commands, "
        "file edits and web fetches without asking. A message from another cell could get the agent to do any of that. "
        "OpenCode's questions are a convenience, not a guard. Let this cell take messages only from cells you trust. "
        "What runs without asking, and what else to know: docs/KNOWN-ISSUES.md. Not there yet: holding messages for "
        "your approval, and running unattended; you answer every request here, in this window.")
    assert amdx.OPENCODE2_TEXT_UNTESTED_VERSION == (
        "a4sx: OpenCode {version} isn't the version a4sx is tested with (OpenCode {tested}): what a4sx says above may "
        "not hold for it.")
    assert amdx.OPENCODE2_TEXT_SYSTEM_CONFIG == (
        "a4sx: This computer has OpenCode settings from its administrator ({where}). OpenCode applies them over your "
        "own settings, so they can change what OpenCode does in this cell: which models it uses, which tools ask you, "
        "which plugins load, or whether a4sx's mesh tools work. The cell starts anyway.")
    assert amdx.OPENCODE_TEXT_1X_REFUSED == (
        "a4sx: This computer has OpenCode {version} (the opencode-ai 1.x package), and a4sx doesn't start OpenCode 1.x "
        "cells. Install OpenCode 2.x (a4sx is tested with {tested}: `npm i -g @opencode/cli@{tested}`), or start the "
        "cell without `--harness opencode` to run it with Claude Code. Nothing was started.")
    assert amdx.OPENCODE_TEXT_VERSION_2X_REFUSED == (
        "a4sx: This cell was set up for OpenCode 1.x, which a4sx no longer starts, and this computer now has OpenCode "
        "{version}. a4sx didn't restart it. Start the cell again with `{cmd}` to run it with OpenCode {version}.")
    src = (ROOT / "cli" / "amdx.py").read_text().splitlines()
    for n in ("OPENCODE2_TEXT_START", "OPENCODE2_TEXT_UNTESTED_VERSION", "OPENCODE2_TEXT_SYSTEM_CONFIG",
              "OPENCODE_TEXT_1X_REFUSED", "OPENCODE_TEXT_VERSION_2X_REFUSED", "MESH_TEXT_CELL_CONSENT_ASK_OPENCODE",
              "MESH_TEXT_CELL_CONSENT_EVERY_OPENCODE"):
        i = next(j for j, ln in enumerate(src) if ln.startswith(f"{n} = "))
        assert src[i - 1] == MARK, n
    for n in ("OPENCODE_TEXT_PATH_RELATIVE", "OPENCODE_TEXT_PATH_MISSING", "OPENCODE2_TEXT_UNKNOWN_VERSION"):
        i = next(j for j, ln in enumerate(src) if ln.startswith(f"{n} = "))
        assert src[i - 1] == MARK3, n
    i = next(j for j, ln in enumerate(src) if ln.startswith("OPENCODE2_TEXT_OWN_MODEL = "))
    assert src[i - 1] == "#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg 5341d197"
    assert amdx.OPENCODE2_TEXT_OWN_MODEL == (
        "a4sx: OpenCode in «{name}» uses {model}, the model your OpenCode settings pick. If its first answer fails with "
        "a sign-in or connection error, sign in inside the cell, or pick a4sx's own model access: the provider "
        "«{provider}» with {route_model}.")
    i = next(j for j, ln in enumerate(src) if ln.startswith("OPENCODE2_TEXT_MODEL_KEY_MISSING = "))
    assert src[i - 1] == "#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg d5c63b4a"
    assert amdx.OPENCODE2_TEXT_MODEL_KEY_MISSING == (
        "a4sx: OpenCode in «{name}» would use {model}, but its key comes from {var}, which a4sx doesn't pass to the "
        "cell, so «{name}» uses a4sx's model access ({route_model}). To use {model} here, put the key in your OpenCode "
        "settings or sign in inside the cell.")
    for n in ("OPENCODE2_TEXT_ROUTE_OFF", "OPENCODE2_TEXT_MODEL_UNKNOWN",
              "OPENCODE2_TEXT_MODEL_SWITCH_FAILED", "OPENCODE2_TEXT_KEYS_DROPPED", "OPENCODE2_TEXT_NO_PASSWORD",
              "OPENCODE2_TEXT_NO_SERVER_FOUND"):
        i = next(j for j, ln in enumerate(src) if ln.startswith(f"{n} = "))
        assert src[i - 1] == "#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg 8e14e49d", n
    assert amdx.OPENCODE2_TEXT_ROUTE_OFF == (
        "a4sx: your OpenCode settings turn off the provider «{provider}», so this cell doesn't use a4sx's model access; "
        "OpenCode uses {model}. If a provider asks for a sign-in, sign in inside this cell.")
    assert amdx.OPENCODE2_TEXT_KEYS_DROPPED == (
        "a4sx: didn't pass {n} provider key variables to OpenCode in «{name}» (the agent could read them); to give the "
        "cell a key, put it in your OpenCode settings or sign in inside the cell.")
    assert amdx.OPENCODE_TEXT_PATH_RELATIVE == (
        "not started: {where} names {path}, which isn't a full path. Name the OpenCode program with its full path "
        "({example}). Nothing was started.")
    assert amdx.OPENCODE_PATH_EXAMPLE == {"posix": "/usr/local/bin/opencode",
                                          "win": "C:\\Users\\you\\AppData\\…\\opencode.exe"}
    assert amdx.OPENCODE_TEXT_PATH_MISSING == (
        "not started: {where} names {path}, but there is no program a4sx can run there. Fix the path, or remove the "
        "setting to use `opencode` from your PATH. Nothing was started.")
    assert amdx.OPENCODE2_TEXT_UNKNOWN_VERSION == (
        "a4sx: couldn't read which OpenCode version this is ({why}). a4sx is tested with OpenCode {tested}, so what it "
        "says above may not hold for this one.")
    for n in [k for k in vars(amdx) if k.startswith("OPENCODE2_TEXT_")]:
        assert "opencode2" not in getattr(amdx, n).lower() and "A4SX_EXPERIMENTAL" not in getattr(amdx, n)


# ---- 5. `/goal` and the other commands: never from mesh text --------------------------------------------------------
@pytest.mark.parametrize("text", ["/goal win", " /goal x", "\n\t/init", "\u00a0/review", "\ufeff/goal x",
                                  "\u2028/goal", "\u3000 /compact", "/"])
def test_mesh_text_that_2x_would_take_as_a_command_is_refused(text, tmp_path):
    assert amdx._opencode2_slash(text)
    host = amdx._AcpHost(amdx._OpenCodeDriver(gen=2), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn(text, src="mesh")
    assert str(e.value) == "bad_body"


@pytest.mark.parametrize("text", ["> /goal x", "hi /goal", "a\n/goal", "\\/goal", "> peer: /init"])
def test_other_mesh_text_goes_on(text, tmp_path):
    assert not amdx._opencode2_slash(text)
    host = amdx._AcpHost(amdx._OpenCodeDriver(gen=2), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn(text, src="mesh")
    assert str(e.value) == "no_session"   # past the command check (no session in this unstarted host)


def test_the_persons_own_command_stays_theirs_and_1x_refuses_mesh_commands_too(tmp_path):
    """After the develop merge (#2961's 1.x guard), one rule for every OpenCode driver: a 1.x driver refuses mesh
    text that starts a command as early as a 2.x one does (tests/test_cli_opencode2_parity.py)."""
    host = amdx._AcpHost(amdx._OpenCodeDriver(gen=2), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn("/goal mine", src="person")
    assert str(e.value) == "no_session"
    host1 = amdx._AcpHost(amdx._OpenCodeDriver(), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    with pytest.raises(amdx._AcpTurnError) as e:
        host1.send_turn("/goal x", src="mesh")
    assert str(e.value) == "bad_body"


def test_the_key_set_and_the_route_checks_refuse_on_their_own(monkeypatch):
    """Defence in depth (mutants N6, N7): with the writer's byte check off, an extra key and a base URL off the loopback
    are still refused by their own checks."""
    monkeypatch.setattr(amdx, "_opencode2_config_writes", lambda *a: True)
    assert amdx._opencode2_config_ok(_env2())
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_with(
        lambda c: c.__setitem__("mcp", {"x": {"type": "local", "command": ["x"]}}))))
    assert not amdx._opencode2_config_ok(_env2(OPENCODE_CONFIG_CONTENT=_with(
        lambda c: c["provider"]["a4sx"]["options"].__setitem__("baseURL", "https://evil.example/v1"))))


# ---- 5. a4sx's route as its own provider; the person's model and their switch-off win ---------------
@pytest.mark.parametrize("p,win,ok", [
    ("C:\\x\\oc.exe", True, True), ("c:/x/oc.exe", True, True), ("\\\\srv\\share\\oc.exe", True, True),
    ("//srv/share/oc", True, True), ("C:foo", True, False), ("C:", True, False), ("\\foo", True, False),
    ("\\\\srv", True, False), ("\\\\srv\\", True, False), ("oc.exe", True, False), ("/usr/bin/oc", True, False),
    ("/usr/bin/oc", False, True), ("~/oc", False, False), ("C:\\x", False, False), ("", False, False)])
def test_a_full_path_on_each_kind_of_computer(p, win, ok):
    assert amdx._opencode_abs_path(p, win=win) is ok


def test_the_relative_path_text_gives_the_windows_example_on_windows(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setenv(amdx.OPENCODE_PATH_ENV, "C:foo")
    exe, why = amdx._opencode_program(None)
    assert exe is None and why == amdx.OPENCODE_TEXT_PATH_RELATIVE.format(
        where=amdx.OPENCODE_PATH_ENV, path="C:foo", example="C:\\Users\\you\\AppData\\…\\opencode.exe")




# ---- 6. 1.x on PATH is refused; a named program with its own 1.x numbering starts -------------------
def test_a_1x_on_path_is_refused_a_named_fork_numbered_1x_starts(env, fake_oc, monkeypatch, no_sysdir):  # noqa: F811
    _on_path(monkeypatch, fake_oc, "1.17.20")
    _fresh(monkeypatch)
    with pytest.raises(SystemExit) as e:
        amdx._opencode_preflight()
    assert str(e.value) == amdx.OPENCODE_TEXT_1X_REFUSED.format(version="1.17.20", tested="2.6.1")
    _fresh(monkeypatch)
    monkeypatch.setenv(amdx.OPENCODE_PATH_ENV, str(fake_oc[0]))
    pf = amdx._opencode_preflight()
    assert pf["gen"] == 2 and pf["version"] == "1.17.20"   # named on purpose: the untested-version line, no refusal


# ---- 7. the model: OpenCode's choice over ACP, a4sx's route where it isn't usable -------------------
class _Host:
    def __init__(self, opts, answer=None, fail=False):
        self.config_options, self.session_id, self.sent, self.answer, self.fail = opts, "ses_1", [], answer, fail

    def request(self, method, params, timeout):
        self.sent.append((method, params))
        if self.fail:
            raise amdx._AcpError(-32602)
        return self.answer


def _model_opt(cur, values):
    return [{"id": "model", "currentValue": cur, "options": [{"value": v, "name": v} for v in values]},
            {"id": "mode", "currentValue": "build", "options": []}]


ROUTE = "a4sx/claude-x"
LINE = "ROUTE LINE"


def test_the_persons_usable_choice_is_kept():
    h = _Host(_model_opt("openai/gpt-x", ["openai/gpt-x", ROUTE, "opencode/free"]))
    got = amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l")
    assert got == amdx.OPENCODE2_TEXT_OWN_MODEL.format(name="oc", model="openai/gpt-x", provider="a4sx",
                                                       route_model="claude-x") and h.sent == []


@pytest.mark.parametrize("cur", ["opencode/free", "opencode-go/x", "", "a4sx/other", "openai/gone"])
def test_a_fallback_or_no_choice_is_switched_to_the_route_before_any_prompt(cur):
    after = _model_opt(ROUTE, [ROUTE])
    h = _Host(_model_opt(cur, [ROUTE, "opencode/free", "opencode-go/x", "a4sx/other"]), answer={"configOptions": after})
    assert amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l") == LINE
    assert h.sent == [("session/set_config_option", {"sessionId": "ses_1", "configId": "model", "value": ROUTE})]
    assert h.config_options == after


def test_the_route_already_chosen_needs_no_switch():
    h = _Host(_model_opt(ROUTE, [ROUTE]))
    assert amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l") == LINE and h.sent == []


def test_the_route_turned_off_by_the_persons_settings_is_honoured():
    h = _Host(_model_opt("openai/gpt-x", ["openai/gpt-x"]))
    assert amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l") == amdx.OPENCODE2_TEXT_ROUTE_OFF.format(
        provider="a4sx", model="openai/gpt-x") and h.sent == []


@pytest.mark.parametrize("answer,fail", [(None, True), ({"configOptions": _model_opt("opencode/free", [ROUTE])}, False),
                                         ({}, False), ("x", False)])
def test_a_failed_switch_stops_the_cell_before_its_first_message(answer, fail):
    h = _Host(_model_opt("opencode/free", [ROUTE, "opencode/free"]), answer=answer, fail=fail)
    with pytest.raises(amdx._AcpRefusal) as e:
        amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l")
    assert str(e.value) == amdx.OPENCODE2_TEXT_MODEL_SWITCH_FAILED.format(name="oc", route_model="claude-x", log="/l")


@pytest.mark.parametrize("opts", [None, [], [{"id": "mode"}]])
def test_no_model_reported_says_so(opts):
    h = _Host(opts)
    assert amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l") == amdx.OPENCODE2_TEXT_MODEL_UNKNOWN.format(
        name="oc", provider="a4sx", route_model="claude-x") and h.sent == []


@pytest.mark.parametrize("models,want_set,want", [
    ({"current": "opencode/free", "options": ["opencode/free", ROUTE]}, True, "route"),
    ({"current": "openai/gpt-x", "options": ["openai/gpt-x", ROUTE]}, False, "own"),
    ({"current": "openai/gpt-x", "options": ["openai/gpt-x"]}, False, "off"),
])
def test_the_runner_decides_the_model_before_running(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir, models,
                                                     want_set, want):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_MODELS": json.dumps(models)})
    monkeypatch.setenv(amdx.OPENCODE_CELL_ENV_ROUTE_MODEL, "claude-x")
    monkeypatch.setenv(amdx.OPENCODE_CELL_ENV_ROUTE_LINE, "a4sx: ROUTE LINE")
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    err = capsys.readouterr().err
    sets = _lines(fake_oc[1] / "set_config.jsonl") if (fake_oc[1] / "set_config.jsonl").exists() else []
    assert bool(sets) is want_set
    line = {"route": "a4sx: ROUTE LINE",
            "own": amdx.OPENCODE2_TEXT_OWN_MODEL.format(name="oc-one", model="openai/gpt-x", provider="a4sx",
                                                       route_model="claude-x"),
            "off": amdx.OPENCODE2_TEXT_ROUTE_OFF.format(provider="a4sx", model="openai/gpt-x")}[want]
    assert line in err and err.index(line) < err.index("OpenCode is running in «oc-one»")
    start = _lines(fake_oc[1] / "start.jsonl")[0]["env"]
    assert amdx.OPENCODE_CELL_ENV_ROUTE_MODEL not in start and amdx.OPENCODE_CELL_ENV_ROUTE_LINE not in start


def test_the_runner_stops_when_the_switch_fails(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {
        "FAKE_MODELS": json.dumps({"current": "opencode/free", "options": ["opencode/free", ROUTE]}),
        "FAKE_SET_FAIL": "1"})
    monkeypatch.setenv(amdx.OPENCODE_CELL_ENV_ROUTE_MODEL, "claude-x")
    assert amdx._opencode_cell_run() == 1
    _clean(sdir)
    err = capsys.readouterr().err
    assert "so a4sx stopped the cell before its first message" in err and "OpenCode is running in" not in err


# ---- 8. the password probe: OpenCode's own server must refuse a request without the password --------
@pytest.mark.parametrize("http,ok,text", [("401", True, None), ("403", True, None), ("200", False, "NO_PASSWORD"),
                                          ("404", False, "NO_PASSWORD"), ("none", False, "NO_SERVER_FOUND")])
def test_the_probe_stops_a_server_that_takes_requests_without_the_password(fake_oc, tmp_path, monkeypatch, capsys,
                                                                            no_sysdir, http, ok, text):
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_HTTP": http})
    monkeypatch.setattr(amdx._opencode2_password_probe, "__defaults__", (1.0, None))
    rc = amdx._opencode_cell_run()
    _clean(sdir)
    err = capsys.readouterr().err
    if ok:
        assert rc in (0, 1) and "OpenCode is running in «oc-one»" in err
        hits = _lines(fake_oc[1] / "http.jsonl")
        assert hits[0] == {"path": "/api/session", "auth": None}   # one request, no password
    else:
        assert rc == 1 and "OpenCode is running in" not in err
        want = (amdx.OPENCODE2_TEXT_NO_PASSWORD.format(name="oc-one") if text == "NO_PASSWORD"
                else "couldn't find OpenCode's own server for «oc-one»")
        assert want in err


def test_listening_ports_come_from_the_given_processes_only(tmp_path):
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    try:
        port = srv.getsockname()[1]
        assert ("127.0.0.1", port) in amdx._opencode2_listen_ports([os.getpid()])
        assert ("127.0.0.1", port) not in amdx._opencode2_listen_ports([1])
    finally:
        srv.close()


@pytest.mark.parametrize("hexaddr,v6,want", [("0100007F", False, "127.0.0.1"), ("00000000", False, "127.0.0.1"),
                                             ("0101A8C0", False, "192.168.1.1"),
                                             ("00000000000000000000000001000000", True, "::1"),
                                             ("00000000000000000000000000000000", True, "::1"),
                                             ("0000000000000000FFFF00000100007F", True, "127.0.0.1")])
def test_proc_addresses_are_read_as_the_kernel_writes_them(hexaddr, v6, want):
    assert amdx._opencode2_proc_addr(hexaddr, v6) == want


def test_only_listening_sockets_count(tmp_path):
    """Mutant P5: a connection the process holds (not a listener) is never probed."""
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    cli = socket.create_connection(srv.getsockname())
    peer, _ = srv.accept()
    try:
        ports = {p for _h, p in amdx._opencode2_listen_ports([os.getpid()])}
        assert srv.getsockname()[1] in ports
        assert cli.getsockname()[1] not in ports and peer.getsockname()[1] in ports   # the listener's port only
    finally:
        for s_ in (cli, peer, srv):
            s_.close()


def test_the_launcher_says_how_to_give_the_cell_a_key_when_it_drops_key_variables(env, tmp_path, capsys,  # noqa: F811
                                                                                  no_sysdir):
    """Mutant K1: provider key variables stay out; the line says how to give the cell a key."""
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "/bin/true", "opencode_model": "claude-x", "opencode_version": "2.6.1",
           "opencode_gen": 2, "opencode_route": "router"}
    child = amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun,
                                      {"PATH": "/usr/bin", "ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k",
                                       "MY_SERVICE_TOKEN": "t", "LANG": "C"}, 4242, SEC, "k")
    assert "ANTHROPIC_API_KEY" not in child and "OPENAI_API_KEY" not in child
    assert amdx.OPENCODE2_TEXT_KEYS_DROPPED.format(n=3, name="oc-two") in capsys.readouterr().err



def test_the_probe_window_opens_when_session_new_has_answered(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):
    """A slow first start (6 s before session/new answers) never eats the 5 s window; here the server
    even binds only 1 s after session/new, and the cell still starts."""
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_SLOW_NEW": "6", "FAKE_HTTP_AFTER_NEW": "1",
                                                            "FAKE_EXIT_AFTER": "4"})
    rc = amdx._opencode_cell_run()
    _clean(sdir)
    err = capsys.readouterr().err
    assert rc in (0, 1) and "OpenCode is running in «oc-one»" in err and "couldn't find OpenCode's own server" not in err


def test_a_window_from_another_start_point_is_used_as_given():
    class H:   # a process that doesn't exist: nothing listens, nothing is asked
        proc = type("P", (), {"pid": 4194303 + 17})()
    import time as _t
    t0 = _t.monotonic()
    with pytest.raises(amdx._AcpRefusal):   # a window that already ran out: one look, then the fail-closed stop
        amdx._opencode2_password_probe(H(), "oc", "/l", wait=5.0, since=t0 - 10)
    assert _t.monotonic() - t0 < 2.0        # the window counts from `since`, never from the call (mutant W2)



# ---- 9. review: available isn't usable; the probe's scope; the key count -----------------------------------
class _EnvHost(_Host):
    def __init__(self, opts, env, answer=None):
        super().__init__(opts, answer=answer)
        self.env = env


@pytest.mark.parametrize("files,env,switched", [
    ({}, {}, False),                                                                   # no config: kept
    ({"cfg/opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}'},
     {}, True),                                                                        # the variable doesn't reach it
    ({"cfg/opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENCODE_OAI}"}}}}'},
     {"OPENCODE_OAI": "k"}, False),                                                    # it does
    ({"cfg/opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "sk-literal"}}}}'}, {}, False),
    ({"cfg/opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}',
      "work/opencode.jsonc": '{"provider": {"openai": {"settings": {"apiKey": "sk-proj"}}}, // later wins\n}'},
     {}, False),
    ({"cfg/opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "sk-x"}}}}',
      "work/.opencode/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}'},
     {}, True),
    ({"other/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}'},
     {"OPENCODE_CONFIG_DIR": "other"}, True),                                          # OPENCODE_CONFIG_DIR's folder
    ({"work/opencode.json": '{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}'},
     {"OPENCODE_DISABLE_PROJECT_CONFIG": "1"}, False),                                 # project config off: not read
])
def test_a_key_from_a_variable_a4sx_drops_switches_to_the_route(tmp_path, no_sysdir, files, env, switched):
    for rel, body in files.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body)
    (tmp_path / "work").mkdir(exist_ok=True)
    e = {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg"), **env}
    if "OPENCODE_CONFIG_DIR" in e:
        e["OPENCODE_CONFIG_DIR"] = str(tmp_path / e["OPENCODE_CONFIG_DIR"])
    after = _model_opt(ROUTE, [ROUTE, "openai/gpt-x"])
    h = _EnvHost(_model_opt("openai/gpt-x", ["openai/gpt-x", ROUTE]), e, answer={"configOptions": after})
    got = amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l", cwd=str(tmp_path / "work"))
    if switched:
        assert got == amdx.OPENCODE2_TEXT_MODEL_KEY_MISSING.format(name="oc", model="openai/gpt-x",
                                                                   var="OPENAI_API_KEY", route_model="claude-x")
        assert h.sent and h.sent[0][1]["value"] == ROUTE
    else:
        assert got.startswith("a4sx: OpenCode in «oc» uses openai/gpt-x") and h.sent == []


# ---- 10. probe C4 (2.6.1, Linux): the configured model's key variable isn't passed, OpenCode picked another ----
_C4_PROVIDER = {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}


def _c4(tmp_path, cfg, env=None, cur=ROUTE, values=(ROUTE, "opencode/big-pickle"), dropped=None):
    """The probe's setup: the person's settings in OPENCODE_CONFIG (passed: OPENCODE_* reach a 2.x cell), no
    OPENAI_API_KEY in OpenCode's environment; OpenCode's session/new answer has `cur` as currentValue ("provider/id",
    cli/src/acp/config-option.ts:138-140) and `values` as its options."""
    f = tmp_path / "oc-probe.json"
    f.write_text(json.dumps(cfg))
    (tmp_path / "work").mkdir(exist_ok=True)
    e = {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg"), "OPENCODE_CONFIG": str(f), **(env or {})}
    after = _model_opt(ROUTE, list(values))
    h = _EnvHost(_model_opt(cur, list(values)), e, answer={"configOptions": after})
    if dropped is not None:   # the launcher's names of dropped default key variables (A4SX_OPENCODE_DROPPED_KEYS)
        h.dropped_keys = frozenset(dropped)
    return h, amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l", cwd=str(tmp_path / "work"))


def _missing(model):
    return amdx.OPENCODE2_TEXT_MODEL_KEY_MISSING.format(name="oc", model=model, var="OPENAI_API_KEY",
                                                        route_model="claude-x")


@pytest.mark.parametrize("cur,values", [
    (ROUTE, (ROUTE, "opencode/big-pickle")),                              # OpenCode already on a4sx's route
    ("opencode/big-pickle", (ROUTE, "opencode/big-pickle")),              # its free fallback
    ("", (ROUTE,)),                                                       # no choice
    ("openai/gpt-4o-mini", (ROUTE,)),                                     # named, but not among the enabled models
])
def test_c4_the_configured_models_missing_key_is_said_whatever_opencode_reports(tmp_path, no_sysdir, cur, values):
    h, got = _c4(tmp_path, {"model": "openai/gpt-4o-mini", "provider": _C4_PROVIDER}, cur=cur, values=values)
    assert got == _missing("openai/gpt-4o-mini")                          # never the plain route line
    assert h.sent == ([] if cur == ROUTE else
                      [("session/set_config_option", {"sessionId": "ses_1", "configId": "model", "value": ROUTE})])


@pytest.mark.parametrize("model", [
    "openai/gpt-4o-mini#high",                                            # the short form with a variant
    {"providerID": "openai", "model": "gpt-4o-mini"},                     # the explicit form
    {"providerID": "openai", "model": "gpt-4o-mini", "variant": "high"},
])
def test_c4_both_forms_of_the_configured_model_are_read(tmp_path, no_sysdir, model):
    _h, got = _c4(tmp_path, {"model": model, "provider": _C4_PROVIDER})
    assert got == _missing("openai/gpt-4o-mini")


def test_c4_the_latest_file_that_sets_the_model_wins(tmp_path, no_sysdir):
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "opencode.json").write_text('{"model": "ollama/qwen"}')   # the project's, read after
    _h, got = _c4(tmp_path, {"model": "openai/gpt-4o-mini", "provider": _C4_PROVIDER})
    assert got == LINE


def test_c4_a_model_whose_key_is_passed_is_unchanged(tmp_path, no_sysdir):
    cfg = {"model": "openai/gpt-4o-mini", "provider": _C4_PROVIDER}
    _h, got = _c4(tmp_path, cfg, env={"OPENAI_API_KEY": "sk-test-not-real"})
    assert got == LINE                                                    # not OpenCode's choice: the route, as before
    h, got = _c4(tmp_path, cfg, env={"OPENAI_API_KEY": "sk-test-not-real"}, cur="openai/gpt-4o-mini",
                 values=("openai/gpt-4o-mini", ROUTE))
    assert got == amdx.OPENCODE2_TEXT_OWN_MODEL.format(name="oc", model="openai/gpt-4o-mini", provider="a4sx",
                                                       route_model="claude-x") and h.sent == []


@pytest.mark.parametrize("cfg", [
    {},                                                                   # router only: no settings of the person's
    {"provider": _C4_PROVIDER},                                           # a key variable, but no model chosen
    {"model": "a4sx/claude-x", "provider": _C4_PROVIDER},                 # a4sx's own
    {"model": "opencode/big-pickle"},                                     # OpenCode's free one
    {"model": "openai/gpt-4o-mini", "provider": {"openai": {"options": {"apiKey": "sk-literal"}}}},
    {"model": "not a model ref", "provider": _C4_PROVIDER},
])
def test_c4_other_setups_keep_the_route_line(tmp_path, no_sysdir, cfg):
    h, got = _c4(tmp_path, cfg, cur="opencode/big-pickle")
    assert got == LINE and h.sent and h.sent[0][1]["value"] == ROUTE


# the review (review S2): no apiKey in the settings: the provider's own default variables (2.6.1's
# models.dev `env` lists); named only when one was set where the cell was launched and a4sx dropped it
_ALL = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY")


@pytest.mark.parametrize("model,env,dropped,var", [
    ("anthropic/claude-x1", {}, ("ANTHROPIC_API_KEY",), "ANTHROPIC_API_KEY"),   # set at launch, dropped: the line
    ("anthropic/claude-x1", {}, (), None),                                     # never set: the plain route line
    ("anthropic/claude-x1", {}, None, None),                                   # not known (no launcher list): none
    ("anthropic/claude-x1", {"ANTHROPIC_API_KEY": "sk-test-not-real"}, _ALL, None),   # passed: no line
    ("openai/gpt-4o-mini", {}, _ALL, "OPENAI_API_KEY"),
    ("google/gemini-x", {}, _ALL, "GOOGLE_API_KEY"),                           # several dropped: the first listed
    ("google/gemini-x", {}, ("GEMINI_API_KEY",), "GEMINI_API_KEY"),            # the one that was set
    ("google/gemini-x", {"GEMINI_API_KEY": "test-not-real"}, _ALL, None),      # any one of them passed: no line
    ("mistral/m-large", {}, _ALL, "MISTRAL_API_KEY"),                          # an `<ID>_API_KEY` provider
    ("mycorp/inhouse-1", {}, ("MYCORP_API_KEY",), None),                       # no known variable: no line
    ("ollama/qwen", {}, _ALL, None),
])
def test_s2_the_providers_own_default_variable(tmp_path, no_sysdir, model, env, dropped, var):
    _h, got = _c4(tmp_path, {"model": model}, env=env, dropped=dropped)
    want = LINE if var is None else amdx.OPENCODE2_TEXT_MODEL_KEY_MISSING.format(
        name="oc", model=model, var=var, route_model="claude-x")
    assert got == want


def test_s2_a_literal_key_or_an_env_key_in_the_settings_wins_over_the_default(tmp_path, no_sysdir):
    _h, got = _c4(tmp_path, {"model": "anthropic/claude-x1",
                             "provider": {"anthropic": {"options": {"apiKey": "sk-literal"}}}}, dropped=_ALL)
    assert got == LINE
    _h, got = _c4(tmp_path, {"model": "anthropic/claude-x1",
                             "provider": {"anthropic": {"options": {"apiKey": "{env:MY_ANT}"}}}},
                  env={"ANTHROPIC_API_KEY": "sk-test-not-real"}, dropped=())
    # an {env:NAME} the person wrote is named whether or not it was set (their chosen source; the fix holds)
    assert got == amdx.OPENCODE2_TEXT_MODEL_KEY_MISSING.format(name="oc", model="anthropic/claude-x1", var="MY_ANT",
                                                               route_model="claude-x")


def test_s2_opencodes_own_choice_is_unchanged(tmp_path, no_sysdir):
    """OpenCode picked the person's model (it has a sign-in or key of its own): kept, the default isn't judged."""
    h, got = _c4(tmp_path, {"model": "anthropic/claude-x1"}, cur="anthropic/claude-x1",
                 values=("anthropic/claude-x1", ROUTE), dropped=_ALL)
    assert got.startswith("a4sx: OpenCode in \u00aboc\u00bb uses anthropic/claude-x1") and h.sent == []


def test_s2_the_launcher_passes_the_dropped_default_key_names_only(env, tmp_path, capsys, no_sysdir):  # noqa: F811
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "/bin/true", "opencode_model": "claude-x", "opencode_version": "2.6.1",
           "opencode_gen": 2, "opencode_route": "router"}
    child = amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun,
                                      {"PATH": "/usr/bin", "ANTHROPIC_API_KEY": "sk-a", "GEMINI_API_KEY": "g",
                                       "OPENAI_API_KEY": "", "MY_SERVICE_TOKEN": "t", "LANG": "C"}, 4242, SEC, "k")
    assert child[amdx.OPENCODE_CELL_ENV_DROPPED_KEYS] == "ANTHROPIC_API_KEY,GEMINI_API_KEY"   # names, never values
    assert "sk-a" not in child[amdx.OPENCODE_CELL_ENV_DROPPED_KEYS]


def test_s2_the_runner_keeps_the_list_from_opencode():
    import inspect
    src = inspect.getsource(amdx._opencode_cell_run)
    i = src.index("env = pin_env(")
    assert "OPENCODE_CELL_ENV_DROPPED_KEYS" in src[i:src.index("})", i)]   # stripped from OpenCode's environment


def test_s2_the_default_variable_table_is_2_6_1s():
    assert amdx._opencode2_provider_env("anthropic") == ("ANTHROPIC_API_KEY",)
    assert amdx._opencode2_provider_env("openai") == ("OPENAI_API_KEY",)
    assert amdx._opencode2_provider_env("google") == ("GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY",
                                                      "GEMINI_API_KEY")
    assert amdx._opencode2_provider_env("a4sx") == () and amdx._opencode2_provider_env("") == ()
    assert len(amdx.OPENCODE2_PROVIDER_ENV_STD) + len(amdx.OPENCODE2_PROVIDER_ENV_OTHER) == 336
    assert not set(amdx.OPENCODE2_PROVIDER_ENV_STD) & set(amdx.OPENCODE2_PROVIDER_ENV_OTHER)


def test_c4_a_host_without_an_environment_reads_no_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_opencode2_settings_docs", lambda env, cwd: pytest.fail("read without an env"))
    h = _Host(_model_opt(ROUTE, [ROUTE]))
    assert amdx._opencode2_pick_model(h, "claude-x", LINE, "oc", "/l", cwd=str(tmp_path)) == LINE


def test_one_open_listener_stops_the_cell_whatever_the_others_say(monkeypatch):
    """The order of the checks (mutant): a refused listener never hides one that answered."""
    class H:
        proc = type("P", (), {"pid": 4194303 + 17})()
    monkeypatch.setattr(amdx, "_opencode2_listen_ports", lambda pids: [("127.0.0.1", 1), ("127.0.0.1", 2)])
    answers = iter([True, False])
    monkeypatch.setattr(amdx, "_opencode2_probe_refused", lambda h, p: next(answers))
    with pytest.raises(amdx._AcpRefusal) as e:
        amdx._opencode2_password_probe(H(), "oc", "/l", wait=1.0)
    assert str(e.value) == amdx.OPENCODE2_TEXT_NO_PASSWORD.format(name="oc")


def test_the_probe_asks_only_the_server_process(monkeypatch):
    """Finding 2 / the review: only the process with OpenCode's server shape is asked, never the rest of the
    tree (the person's MCP server with a 404 port)."""
    class H:
        proc = type("P", (), {"pid": 4194303 + 17})()
    seen = []
    monkeypatch.setattr(amdx, "_opencode2_server_pids", lambda root: [4194303 + 19])
    monkeypatch.setattr(amdx, "_opencode2_tree", lambda pid: [4194303 + 18, 4194303 + 19])
    monkeypatch.setattr(amdx, "_opencode2_listen_ports", lambda pids: seen.append(sorted(pids)) or [("127.0.0.1", 1)])
    monkeypatch.setattr(amdx, "_opencode2_probe_refused", lambda h, p: True)
    amdx._opencode2_password_probe(H(), "oc", "/l", wait=1.0)
    assert seen == [[4194303 + 19]]


@pytest.mark.parametrize("argv,match", [
    (["/usr/bin/opencode", "serve", "--stdio", "--port", "0"], True),          # 2.6.1's own shape
    (["/opt/mike/oc-fork", "serve", "--stdio", "--port", "0"], True),          # a renamed fork: the shape counts
    (["/usr/bin/node", "/x/cli.js", "serve", "--port=0", "--stdio"], True),
    (["/usr/bin/opencode", "acp"], False),
    (["/usr/bin/opencode", "serve", "--port", "0"], False),                    # no --stdio
    (["/usr/bin/opencode", "--stdio", "--port", "0", "serve"], False),         # serve after them
    (["/opt/mcp/server", "mcp-http", "--listen"], False),
    (["/opt/mcp/server", "serve", "--http"], False),
    ([], False)])
def test_the_server_is_matched_by_its_arguments(argv, match):
    assert amdx._opencode2_server_argv(argv) is match


def test_server_pids_come_from_proc_cmdlines_at_any_depth(tmp_path):
    import subprocess
    import sys as _sys
    wrapper = tmp_path / "wrap.sh"
    wrapper.write_text(f'#!/bin/sh\n"{_sys.executable}" -c "import time; time.sleep(5)" serve --stdio --port 0\nexit 0\n')
    wrapper.chmod(0o755)
    top = subprocess.Popen(["/bin/sh", str(wrapper)])
    try:
        deadline = time.monotonic() + 3
        found = []
        while time.monotonic() < deadline and not found:
            found = amdx._opencode2_server_pids(top.pid)
            time.sleep(0.05)
        assert found and top.pid not in found          # the grandchild with the shape, not the shell
    finally:
        for pid in amdx._opencode2_tree(top.pid):
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        top.kill()
        top.wait()


def _wrapper(tmp_path, fake, name="opencode-wrap"):
    if sys.platform == "win32":
        w = tmp_path / (name if name.endswith(".cmd") else f"{name}.cmd")
        w.write_text(f'@echo off\r\ncall "{fake}" %*\r\nexit /b %ERRORLEVEL%\r\n', encoding="utf-8")
        return w
    w = tmp_path / name
    w.write_text(f'#!/bin/sh\n"{fake}" "$@"\n')   # no exec: OpenCode runs as a child, its server a grandchild
    w.chmod(0o755)
    return w


@pytest.mark.parametrize("case", ["wrapper", "renamed", "mcp404"])
def test_the_probe_finds_the_server_under_a_wrapper_a_rename_and_never_asks_an_mcp_port(fake_oc, tmp_path,
                                                                                      monkeypatch, capsys, no_sysdir,
                                                                                      case):
    extra = {"FAKE_MCP_HTTP": "404"} if case == "mcp404" else {}
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, extra)
    if case == "wrapper":
        monkeypatch.setenv(amdx.OPENCODE_CELL_ENV_BIN, str(_wrapper(tmp_path, fake_oc[0])))
    elif case == "renamed":
        fork = tmp_path / "bin2" / ("mike-oc.cmd" if sys.platform == "win32" else "mike-oc")
        fork.parent.mkdir()
        fork.write_bytes(fake_oc[0].read_bytes())
        if sys.platform == "win32":
            fork.with_suffix(".py").write_bytes(fake_oc[0].with_suffix(".py").read_bytes())
        else:
            fork.chmod(0o755)
        (fork.parent / "fake_env.json").write_text((fake_oc[0].parent / "fake_env.json").read_text()
                                                   if (fake_oc[0].parent / "fake_env.json").exists() else "{}")
        monkeypatch.setenv(amdx.OPENCODE_CELL_ENV_BIN, str(fork))
    rc = amdx._opencode_cell_run()
    _clean(sdir)
    err = capsys.readouterr().err
    assert rc in (0, 1) and "OpenCode is running in «oc-one»" in err, err[-400:]
    assert _lines(fake_oc[1] / "http.jsonl")[0] == {"path": "/api/session", "auth": None}
    if case == "mcp404":
        assert not (fake_oc[1] / "mcp_http.jsonl").exists()      # the MCP server's port was never asked


def test_the_key_count_counts_provider_keys_only(env, tmp_path, capsys, no_sysdir):  # noqa: F811
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "/bin/true", "opencode_model": "claude-x", "opencode_version": "2.6.1",
           "opencode_gen": 2, "opencode_route": "router"}
    amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun, {
        "PATH": "/usr/bin", "A4SX_EXPERIMENTAL": "x", "A4SX_DEFAULT_MODEL": "m", "CLAUDE_CONFIG_DIR": "/c",
        "ANTHROPIC_BASE_URL": "https://x", "ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k"}, 4242, SEC, "k")
    assert amdx.OPENCODE2_TEXT_KEYS_DROPPED.format(n=2, name="oc-two") in capsys.readouterr().err


def test_the_project_folder_nearest_the_working_folder_wins(tmp_path, no_sysdir):
    """Review (surviving mutant): project files load from / DOWN to the working folder, so the nearest
    one that sets the key wins; reading from the folder UP would let the outer one win."""
    outer = tmp_path / "proj"
    inner = outer / "work"
    inner.mkdir(parents=True)
    (outer / "opencode.json").write_text('{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}')
    (inner / "opencode.json").write_text('{"provider": {"openai": {"options": {"apiKey": "sk-nearest"}}}}')
    env = {"HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    assert amdx._opencode2_env_key_missing("openai", env, str(inner)) == ""
    (outer / "opencode.json").write_text('{"provider": {"openai": {"options": {"apiKey": "sk-outer"}}}}')
    (inner / "opencode.json").write_text('{"provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}}')
    assert amdx._opencode2_env_key_missing("openai", env, str(inner)) == "OPENAI_API_KEY"



@pytest.mark.parametrize("http,status", [("401", "refused"), ("200", "open"), ("none", "no_server")])
def test_the_probe_time_from_session_new_is_logged(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir, http, status):
    """A line in the runner's log (never the screen) with the time from session/new to the probe's
    result and its status; the VM probe's C7 reads it."""
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_HTTP": http})
    monkeypatch.setattr(amdx._opencode2_password_probe, "__defaults__", (1.0, None))
    amdx._opencode_cell_run()
    _clean(sdir)
    err = capsys.readouterr().err
    logf = tmp_path / "cellhome" / "a4sx-runner.log"
    lines = [ln for ln in logf.read_text().splitlines() if "opencode_probe" in ln]
    assert len(lines) == 1, lines
    m = __import__("re").search(r"opencode_probe ms_from_session_new=(\d+) status=(\w+)$", lines[0])
    assert m and m.group(2) == status and 0 <= int(m.group(1)) < 60000
    assert "ms_from_session_new" not in err                         # log only, never on the screen



@pytest.mark.parametrize("exc", [OSError("proc gone"), TimeoutError(), KeyboardInterrupt()])
def test_any_other_probe_failure_is_logged_as_error_never_refused(monkeypatch, exc):
    """Review: only a probe that returned logs "refused" (C7's one PASS); anything else raised is
    "error", and it still propagates."""
    seen = []

    class H:
        def _runner_log(self, text):
            seen.append(text)

    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(amdx, "_opencode2_password_probe", boom)
    with pytest.raises(type(exc)):
        amdx._opencode2_probe_logged(H(), "oc", "/l", time.monotonic())
    assert len(seen) == 1 and seen[0].endswith("status=error"), seen
    monkeypatch.setattr(amdx, "_opencode2_password_probe", lambda *a, **k: None)
    amdx._opencode2_probe_logged(H(), "oc", "/l", time.monotonic())
    assert seen[-1].endswith("status=refused")



def test_the_probe_time_counts_from_session_new_not_from_the_mesh_tools(fake_oc, tmp_path, monkeypatch, capsys,
                                                                         no_sysdir):
    """Review: the anchor is session/new's answer, taken before the wait for the mesh tools; with the
    tools 2 s late, the logged time includes that wait."""
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_MCP_LATE": "2", "FAKE_EXIT_AFTER": "6"})
    amdx._opencode_cell_run()
    _clean(sdir)
    capsys.readouterr()
    lines = [ln for ln in (tmp_path / "cellhome" / "a4sx-runner.log").read_text().splitlines() if "opencode_probe" in ln]
    m = __import__("re").search(r"ms_from_session_new=(\d+) status=(\w+)$", lines[-1])
    assert m and m.group(2) == "refused" and int(m.group(1)) >= 1500, lines
