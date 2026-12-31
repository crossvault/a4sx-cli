"""#2178 item 4 (#2158 follow-ups): launch-profiles.json.

- `launch --config X` and `profile --config X` / `profiles --config X` use the same file (next to the config in use);
- a write keeps keys this CLI doesn't know;
- a combined `profile --set` checks the local file before anything goes to the server;
- `profiles --json` lists the local rows;
- `launch --explain` warns that local_login=false refuses where the start would use Claude Code's own sign-in.
"""
from __future__ import annotations

import json

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_default_profile_local_login import _local, _pns, plain  # noqa: F401


# ---- launch --config X and profile use the same file ----------------------------------------------------------------
def test_profile_config_writes_the_file_launch_config_reads(plain, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(amdx.ENV_PREFIX + "CONFIG", raising=False)
    other = tmp_path / "other"
    other.mkdir()
    cfgx = other / "c.json"
    cfgx.write_text(json.dumps({"version": 1}))
    plain.state.signed_in = False
    assert amdx.cmd_profile(_pns(set=["local_login=false"], config=str(cfgx))) == 0
    lpp = other / amdx.LOCAL_PROFILES_FILE
    assert json.loads(lpp.read_text())["profiles"] == {"default": {"local_login": False}}
    assert str(lpp) in out_of(capsys)
    a = plain.ns(config=str(cfgx))
    assert amdx._local_profiles_path(a) == str(lpp)
    assert amdx._local_login_choice(a, {"version": 1}) == (False, "profile")
    amdx.cmd_profile(_pns(config=str(cfgx)))                   # show: the same file
    assert str(lpp) in out_of(capsys)
    amdx.cmd_profiles(amdx.argparse.Namespace(json=False, config=str(cfgx)))
    assert "local_login=false" in out_of(capsys)


def test_the_cli_takes_config_on_profile_and_profiles(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(amdx, "cmd_profile", lambda a: seen.update(p=a) or 0)
    monkeypatch.setattr(amdx, "cmd_profiles", lambda a: seen.update(s=a) or 0)
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    for argv in (["profile", "--config", "/x/c.json", "--set", "local_login=true"], ["profiles", "--config", "/x/c.json"]):
        monkeypatch.setattr(amdx.sys, "argv", ["a4sx"] + argv)
        try:
            amdx.main()
        except SystemExit as e:
            assert not e.code
    assert seen["p"].config == "/x/c.json" and seen["s"].config == "/x/c.json"
    assert amdx._local_profiles_path(seen["p"]) == "/x/" + amdx.LOCAL_PROFILES_FILE


# ---- a write keeps what it doesn't know --------------------------------------------------------------------------
def test_a_write_keeps_keys_this_cli_doesnt_know(plain, capsys):
    plain.state.signed_in = False
    plain.lpp.write_text(json.dumps({"version": 1, "future_top": {"a": 1}, "profiles": {
        "default": {"local_login": True, "future_key": "x"}, "work": {"future_only": 2}}}))
    amdx._LOCAL_PROFILES_SAID.clear()
    assert amdx.cmd_profile(_pns(set=["local_login=false"])) == 0
    doc = json.loads(plain.lpp.read_text())
    assert doc == {"version": 1, "future_top": {"a": 1}, "profiles": {
        "default": {"local_login": False, "future_key": "x"}, "work": {"future_only": 2}}}
    err = out_of(capsys)
    assert ("a4sx: config: launch-profiles.json has the key profiles.default.future_key, which this a4sx doesn't know "
            "(a newer a4sx may have written it): it is not used here, and kept in the file when a4sx changes it") in err
    assert amdx.cmd_profile(_pns(set=["local_login="])) == 0      # removing local_login keeps the rest of the entry
    assert json.loads(plain.lpp.read_text())["profiles"] == {"default": {"future_key": "x"},
                                                             "work": {"future_only": 2}}


# ---- a combined --set checks the local file first ----------------------------------------------------------------
@pytest.mark.parametrize("text", ["{not json", json.dumps({"version": 9, "profiles": {}})])
def test_a_combined_set_refuses_before_the_server_change_when_the_file_cant_take_it(plain, text):
    plain.lpp.write_text(text)
    plain.answers["/library/profile?name=default"] = (200, {"profile": {"model": "m"}})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=false", "model=x"]))
    msg = str(e.value.code)
    assert msg.startswith("a4sx: config: nothing was changed, on the server or here: ")
    assert msg.endswith("(then run the same command again)")
    assert not [c for c in plain.calls if c[0] == "PUT"] and plain.lpp.read_text() == text


def test_a_combined_set_with_a_good_file_still_sends_the_server_part(plain):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profile?name=default"] = (200, {"profile": {"model": "m"}})
    plain.answers["/library/profiles/default"] = (200, {"profiles": {"default": {"model": "x"}}, "default": "default"})
    assert amdx.cmd_profile(_pns(set=["local_login=false", "model=x"])) == 0
    assert len([c for c in plain.calls if c[0] == "PUT"]) == 1 and _local(plain) == {"default": {"local_login": False}}


# ---- profiles --json ----------------------------------------------------------------------------------------------
def test_profiles_json_lists_the_local_rows(plain, capsys, monkeypatch):
    plain.cfg(default={"local_login": False}, solo={"local_login": True})
    plain.answers["/library/profiles"] = (200, {"profiles": {"default": {"model": "m"}}, "default": "default"})
    monkeypatch.setattr(amdx, "_profile_used_by_cells", lambda base, token: None)
    assert amdx.cmd_profiles(amdx.argparse.Namespace(json=True)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [r["id"] for r in doc["profiles"]] == ["default"]
    assert doc["local_profiles"] == [{"id": "default", "local_login": False, "on_server": True},
                                     {"id": "solo", "local_login": True, "on_server": False}]


# ---- --explain and local_login=false ------------------------------------------------------------------------------
def test_explain_warns_that_local_login_false_refuses_with_nothing_set_up(plain, capsys):
    plain.cfg(default={"local_login": False})
    amdx.cmd_launch(plain.ns(explain=True))   # signed in, a server profile without base_url or router
    out = out_of(capsys)
    assert ("warning: local_login=false from the local profile «default», and nothing here says where the model "
            "traffic goes (no base_url, router or --upstream), so this start is refused instead of using Claude "
            "Code's own sign-in (with no launch profile at all it walks the first-run setup instead). Fix: `a4sx "
            "profile --set base_url=<URL>` (or `--set use_router=true` with a paid workspace), or allow the sign-in "
            "again: `a4sx profile --set local_login=true` (this start only: add --local-login).") in out


def test_explain_signed_out_with_local_login_false_says_it_asks_for_a_sign_in(plain, capsys):
    plain.cfg(default={"local_login": False})
    plain.state.signed_in = False
    amdx.cmd_launch(plain.ns(explain=True))
    out = out_of(capsys)
    assert ("warning: local_login=false from the local profile «default», and there is no a4sx sign-in here, so this "
            "start doesn't use Claude Code's own sign-in: it asks you to sign in to a4sx first (without a terminal it "
            "stops and says so). To start on Claude Code's own sign-in instead: `a4sx profile --set "
            "local_login=true` (this start only: add --local-login).") in out
    assert "so this start is refused" not in out


def test_explain_says_no_fallback_when_local_login_false_and_a_base_url_is_set_up(plain, capsys, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "API_KEY", "k-test")
    plain.cfg(default={"local_login": False})
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example"}})
    amdx.cmd_launch(plain.ns(explain=True, trust_base=True))
    out = out_of(capsys)
    assert ("warning: local_login=false from the local profile «default»: this start uses base_url; should that not "
            "be usable") in out
    assert "refused instead of falling back to Claude Code's own sign-in" in out


def test_a_combined_set_with_a_planted_lock_changes_nothing_on_the_server(plain):
    import os
    plain.cfg(default={"local_login": True})
    os.mkfifo(str(plain.lpp) + ".lock", 0o600)
    plain.answers["/library/profile?name=default"] = (200, {"profile": {"model": "m"}})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=false", "model=x"]))
    assert str(e.value.code).startswith("a4sx: config: nothing was changed, on the server or here: its lock file")
    assert not [c for c in plain.calls if c[0] == "PUT"]
