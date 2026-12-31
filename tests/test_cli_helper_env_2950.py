"""#2950: the system helpers a4sx starts get a minimal environment, never the person's raw one. Each call site is
pinned at its real spawn (subprocess.run / Popen captured, or a fake herdr that records the env it was started
with): the secret-shaped variables (AMDX_DEFAULT_HEADERS, A4SX_SESSION, ANTHROPIC_API_KEY, POLARIS_X, GITHUB_TOKEN)
never reach it, and what that helper needs does.

Sites: omarchy-agent-account-home, herdr (7 calls), Windows PowerShell (_deploy_ps), sudo (3 calls), the keyring and
keychain tools, qrencode, taskkill, bwrap, ps, ioreg: an allow-list (_helper_env). --notify-cmd and a --config link's
command (ssh, ipc_proxy.link_cmd_env): the person's own commands, so their env minus a4sx's, other agents' and
secret-shaped variables (_notify_cmd_env; the link keeps SSH_AUTH_SOCK)."""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import stat
import sys
import threading
import types

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_helper_env_2950", cache=False)

SECRETS = {"AMDX_DEFAULT_HEADERS": "Authorization: Bearer hdr-secret", "A4SX_SESSION": "sess-secret",
           "ANTHROPIC_API_KEY": "sk-ant-secret", "POLARIS_X": "polaris-secret", "GITHUB_TOKEN": "ghp-secret"}
BASICS = {"PATH": "/usr/bin:/bin", "HOME": "/home/p", "USER": "p", "LOGNAME": "p", "TMPDIR": "/tmp/p",
          "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
          "XDG_RUNTIME_DIR": "/run/user/1000", "HTTPS_PROXY": "http://proxy:3128", "https_proxy": "http://proxy:3128"}


def _no_secret(env: dict) -> None:
    assert env is not None, "the helper got the person's raw environment (env=None)"
    leaked = sorted(set(SECRETS) & set(env))
    assert not leaked, f"secret-shaped variables reached the helper: {leaked}"
    assert not any(v in SECRETS.values() for v in env.values())


@pytest.fixture
def person(monkeypatch):
    """The person's environment: the basics, the secrets, and what the helpers need (the call site's own names)."""
    for k in list(os.environ):
        if k.upper().startswith(("A4SX_", "AGENT_MDX_", "AMDX_", "POLARIS_", "ANTHROPIC_", "HERDR_", "OMARCHY_")):
            monkeypatch.delenv(k, raising=False)
    for k, v in {**BASICS, **SECRETS}.items():
        monkeypatch.setenv(k, v)
    return monkeypatch


class _Rec:
    """subprocess.run / Popen stand-in: records (argv, env) and answers `result`."""

    def __init__(self, result=None, raise_=None):
        self.calls, self.result, self.raise_ = [], result, raise_

    def __call__(self, argv, *a, **kw):
        self.calls.append((list(argv), kw.get("env")))
        if self.raise_ is not None:
            raise self.raise_
        return self.result if self.result is not None else types.SimpleNamespace(
            returncode=0, stdout="", stderr="", pid=4242)


# --- the shared allow-list --------------------------------------------------------------------------------------------

def test_helper_env_keeps_the_basics_and_nothing_secret_shaped(person):
    person.setenv("MISE_DATA_DIR", "/home/p/.local/share/mise")
    person.setenv("MISE_GITHUB_TOKEN", "mise-secret")
    person.setenv("MISE_URL", "https://u:pw@mirror.example/")
    person.setenv("OPENAI_API_KEY", "openai-secret")
    person.setenv("SSH_AUTH_SOCK", "/run/ssh-agent")
    env = amdx._helper_env(win=False)
    _no_secret(env)
    for k, v in BASICS.items():
        if sys.platform == "win32" and k == "https_proxy":
            continue
        assert env[k] == v
    assert env["MISE_DATA_DIR"] == "/home/p/.local/share/mise"
    for k in ("MISE_GITHUB_TOKEN", "MISE_URL", "OPENAI_API_KEY", "SSH_AUTH_SOCK"):
        assert k not in env
    # a helper keeps the person's proxy even with credentials in it (the value check is MISE_*'s only)
    person.setenv("HTTPS_PROXY", "http://u:pw@proxy:3128")
    assert amdx._helper_env(win=False)["HTTPS_PROXY"] == "http://u:pw@proxy:3128"
    # an extra name that looks like a secret is still never passed
    assert "GITHUB_TOKEN" not in amdx._helper_env(("GITHUB_TOKEN",), win=False)


def test_helper_env_on_windows_compares_names_case_insensitively():
    base = {"SystemRoot": r"C:\Windows", "Path": r"C:\Windows\system32", "ComSpec": "cmd.exe", "Temp": r"C:\t",
            "UserProfile": r"C:\Users\p", "AppData": r"C:\Users\p\AppData\Roaming", "PathExt": ".COM;.EXE",
            "LocalAppData": r"C:\Users\p\AppData\Local", "WinDir": r"C:\Windows", "Tmp": r"C:\t", **SECRETS,
            "Anthropic_Api_Key": "sk-ant-secret2", "Amdx_Default_Headers": "x"}
    env = amdx._helper_env(base=base, win=True)
    _no_secret(env)
    assert {"SystemRoot", "Path", "ComSpec", "Temp", "UserProfile", "AppData", "PathExt", "LocalAppData", "WinDir",
            "Tmp"} <= set(env)
    assert "Anthropic_Api_Key" not in env and "Amdx_Default_Headers" not in env
    assert "SystemRoot" not in amdx._helper_env(base=base, win=False)


# --- omarchy-agent-account-home --------------------------------------------------------------------------------------

def test_omarchy_account_home_gets_a_helper_env_with_its_desktop_and_omarchy_settings(person, tmp_path):
    import shutil
    import subprocess
    acct = tmp_path / "acct"
    acct.mkdir()
    (acct / "auth.json").write_text("{}")
    rec = _Rec(types.SimpleNamespace(stdout=str(acct) + "\n", returncode=0))
    person.setattr(shutil, "which", lambda c: "/usr/bin/" + c if c == "omarchy-agent-account-home" else None)
    person.setattr(subprocess, "run", rec)
    base = {**BASICS, **SECRETS, "DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-1",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus", "OMARCHY_PATH": "/home/p/.local/share/omarchy",
            "HYPRLAND_INSTANCE_SIGNATURE": "abc_123_456", "XDG_CURRENT_DESKTOP": "Hyprland"}
    assert amdx._grok_auth_path({}, base) == str(acct / "auth.json")
    (argv, env), = rec.calls
    assert argv == ["omarchy-agent-account-home", "grok"]
    _no_secret(env)
    for k in ("PATH", "HOME", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
              "OMARCHY_PATH", "HYPRLAND_INSTANCE_SIGNATURE", "XDG_CURRENT_DESKTOP"):
        assert env[k] == base[k], k


# --- herdr: the real spawn, a fake herdr that records the env it got 

HERDR_FAKE = """#!{py}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")
a = sys.argv[1:]
if a == ["--version"]:
    print("herdr 0.9.5")
elif a[:2] == ["pane", "current"]:
    print(json.dumps({{"result": {{"pane": {{"pane_id": os.environ.get("HERDR_PANE_ID", "")}}}}}}))
elif a[:2] == ["pane", "get"]:
    print(json.dumps({{"result": {{"pane": {{"pane_id": a[2], "focused": False,
                                           "agent_session": {{"source": "herdr:claude"}}}}}}}}))
elif a[:2] == ["workspace", "list"]:
    print(json.dumps({{"result": {{"workspaces": []}}}}))
sys.exit(0)
"""


@pytest.fixture
def herdr(person, tmp_path):
    b = tmp_path / "fakebin"
    b.mkdir()
    exe = b / "herdr"
    exe.write_text(HERDR_FAKE.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    person.setenv("PATH", f"{b}{os.pathsep}{os.environ['PATH']}")
    person.setenv("HERDR_ENV", "1")
    person.setenv("HERDR_PANE_ID", "w1:p2")
    person.setenv("HERDR_SOCKET_PATH", str(tmp_path / "herdr.sock"))
    person.setenv("HERDR_BIN_PATH", str(exe))
    person.setattr(amdx, "HERDR_RETRY_S", 0.0)
    person.delenv("IS_SANDBOX", raising=False)

    def calls():
        log = b / "calls.jsonl"
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    return str(exe), calls


def _until(pred, tick=None, budget=8.0):
    import time
    end = time.monotonic() + budget
    while time.monotonic() < end:
        if tick is not None:
            tick()
        if pred():
            return True
        time.sleep(0.02)
    return pred()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX herdr shebang script and XDG_RUNTIME_DIR helper env")
def test_every_herdr_call_gets_a_helper_env_with_herdr_s_own_variables(herdr, tmp_path):
    exe, calls = herdr
    assert amdx._herdr_version(exe) == (0, 9, 5)                        # --version
    assert amdx._herdr_current_pane(exe, "w1:p2") == "w1:p2"            # pane current
    assert amdx._herdr_pane_claim(exe, "w1:p2") == "herdr:claude"       # pane get
    assert amdx._herdr_pane_in_view(exe, "w1:p2") is False              # pane get (ask)
    log = tmp_path / "proxy.log"
    log.write_text("")
    hold = amdx._herdr_hold_watch(str(log), "reviewer")
    with open(log, "a") as f:
        f.write(json.dumps({"ev": "harness_hold", "from_name": "alice"}) + "\n")
    assert _until(lambda: any(c["argv"][:2] == ["notification", "show"] for c in calls()), hold)
    title = amdx._herdr_title_tick("reviewer")
    assert _until(lambda: any(c["argv"][:2] == ["pane", "report-metadata"] for c in calls()), title)
    info: dict = {}
    restore = amdx._herdr_restore_tick({"sid": "0b6f3c4e-6c1e-4d4e-9c39-0c8d9e1f2a3b"}, "reviewer",
                                       ["launch", "--cell", "reviewer"], info=info)
    assert _until(lambda: info.get("restore") == "registered", restore), info
    got = calls()
    kinds = {tuple(c["argv"][:2]) for c in got}
    assert {("--version",), ("pane", "current"), ("pane", "get"), ("notification", "show"),
            ("pane", "rename"), ("pane", "report-metadata"), ("pane", "report-agent-session")} <= kinds
    for c in got:
        env = c["env"]
        _no_secret(env)
        for k in ("HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HERDR_BIN_PATH", "HOME", "XDG_RUNTIME_DIR"):
            assert env.get(k) == os.environ[k], (c["argv"], k)


# --- Windows PowerShell -----------------------------------------------------------------------------------------------

WIN_NEEDS = {"SystemRoot": r"C:\Windows", "windir": r"C:\Windows", "ComSpec": r"C:\Windows\system32\cmd.exe",
             "PATHEXT": ".COM;.EXE", "PSModulePath": r"C:\Windows\system32\WindowsPowerShell\v1.0\Modules",
             "ProgramFiles": r"C:\Program Files", "ProgramData": r"C:\ProgramData", "USERPROFILE": r"C:\Users\p",
             "ProgramFiles(x86)": r"C:\Program Files (x86)", "ProgramW6432": r"C:\Program Files",
             "CommonProgramFiles": r"C:\Program Files\Common Files",
             "CommonProgramFiles(x86)": r"C:\Program Files (x86)\Common Files",
             "CommonProgramW6432": r"C:\Program Files\Common Files",
             "APPDATA": r"C:\Users\p\AppData\Roaming", "LOCALAPPDATA": r"C:\Users\p\AppData\Local",
             "TEMP": r"C:\Users\p\AppData\Local\Temp", "TMP": r"C:\Users\p\AppData\Local\Temp",
             "HOMEDRIVE": "C:", "HOMEPATH": r"\Users\p", "USERNAME": "p", "COMPUTERNAME": "BOX"}


def test_deploy_powershell_gets_the_system_basics_and_its_args_only(person):
    import subprocess
    for k, v in WIN_NEEDS.items():
        person.setenv(k, v)
    rec = _Rec(types.SimpleNamespace(returncode=0, stdout=b'{"ok": true}\n', stderr=b""))
    person.setattr(subprocess, "run", rec)
    person.setattr(amdx, "_deploy_sysdir", lambda: r"C:\Windows\System32")
    assert amdx._deploy_ps(amdx._DEPLOY_PS_START, {"folder": "\\a4sx\\", "name": "cell-x"}) == {"ok": True}
    (argv, env), = rec.calls
    assert argv[0].endswith("powershell.exe")
    _no_secret(env)
    env_ci = {ek.upper(): ev for ek, ev in env.items()} if sys.platform == "win32" else env
    for k, v in WIN_NEEDS.items():
        assert env_ci.get(k.upper() if sys.platform == "win32" else k) == v, k
    assert json.loads(env[amdx.DEPLOY_PS_ENV]) == {"folder": "\\a4sx\\", "name": "cell-x"}


# --- sudo -------------------------------------------------------------------------------------------------------------

def test_sudo_rule_probe_gets_a_helper_env(person):
    import subprocess
    rec = _Rec()
    rcs = iter((0, 1))
    person.setattr(subprocess, "run", lambda argv, **kw: (rec(argv, **kw), types.SimpleNamespace(
        returncode=next(rcs)))[1])
    person.setattr(amdx, "_mesh_sudo_ok", lambda problems: True)
    assert amdx._mesh_sudo_rule_fixed(amdx.MESH_UID_SUDO_CMD) is True
    assert [a[:3] for a, _ in rec.calls] == [[amdx.MESH_SUDO, "-n", "-l"]] * 2
    for _argv, env in rec.calls:
        _no_secret(env)
        assert env["PATH"] == BASICS["PATH"] and env["HOME"] == BASICS["HOME"]


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX sudo / os.getuid only")
def test_sudo_proxy_start_gets_a_helper_env(person):
    import subprocess
    rec = _Rec(raise_=OSError(2, "stop here"))
    person.setattr(subprocess, "Popen", rec)
    person.setattr(amdx, "_mesh_sudo_ok", lambda problems: True)
    with pytest.raises(amdx.ConfigError):
        amdx._mesh_uid_session({"mesh_id": "m", "uid": {"uid": os.getuid() + 1, "supervisor": "sudo"}}, "alice")
    (argv, env), = rec.calls
    assert argv == [amdx.MESH_SUDO, "-n", amdx.MESH_UID_SUDO_CMD]
    _no_secret(env)
    assert env["PATH"] == BASICS["PATH"] and env["LANG"] == BASICS["LANG"]


# --- ssh: a --config link's command (ipc_proxy) 

class _Stop(Exception):
    pass


LINK_PERSON = {"SSH_AUTH_SOCK": "/run/user/1000/ssh-agent.sock", "DISPLAY": ":0", "KRB5CCNAME": "FILE:/tmp/krb5cc_1",
               "XAUTHORITY": "/home/p/.Xauthority", "WAYLAND_DISPLAY": "wayland-1", "SHELL": "/bin/bash",
               "AWS_PROFILE": "ops", "KUBECONFIG": "/home/p/.kube/config", "DOCKER_HOST": "unix:///run/docker.sock",
               "SSH_ASKPASS": "/usr/bin/ksshaskpass", "USER": "p", "TMPDIR": "/tmp/p",
               "SSH_SK_PROVIDER": "/usr/lib/libsk-libfido2.so", "SSH_SK_HELPER": "/usr/lib/openssh/ssh-sk-helper"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX socketpair stdio inheritance in Proxy.dial")
@pytest.mark.exact_child_path
def test_a_link_command_gets_the_person_s_env_less_secrets_with_the_ssh_agent(person, tmp_path):
    """The real spawn in Proxy.dial: the link command (here a python stand-in for ssh) records the env it got."""
    person.setenv("HOME", str(tmp_path / "home"))  # temp HOME lets conftest leave CLAUDE_CONFIG_DIR unset after strip
    person.setenv("PATH", "/person/bin")  # non-existent person PATH: verifies verbatim passthrough without exposing host openers
    for k, v in LINK_PERSON.items():
        person.setenv(k, v)
    for k in ("XDG_SESSION_TOKEN", "GITHUB_PAT", "CLAUDE_CONFIG_DIR", "IS_SANDBOX", "CLAUDECODE"):
        person.setenv(k, "x")
    person.setenv("DATABASE_URL", "postgres://u:pw@db/x")
    out = tmp_path / "env.json"
    cmd = [sys.executable, "-c", f"import json, os; open({str(out)!r}, 'w').write(json.dumps(dict(os.environ)))"]

    def event(name, **kw):
        raise _Stop(name)
    fake = types.SimpleNamespace(id="P1", links={}, event=event, _on_sup=lambda f, on_abandon=None: f())
    box: dict = {}

    def run():
        try:
            ipc.Proxy.dial(fake, "P2", None, cmd, 0)
        except _Stop as e:
            box["stopped"] = str(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(30)
    assert box.get("stopped") == "dial_failed" and out.exists()
    env = json.loads(out.read_text())
    _no_secret(env)
    for k in (*LINK_PERSON, "PATH", "HOME", "LANG", "XDG_RUNTIME_DIR", "HTTPS_PROXY", "https_proxy"):
        assert env.get(k) == os.environ[k], k
    for k in ("XDG_SESSION_TOKEN", "GITHUB_PAT", "CLAUDE_CONFIG_DIR", "IS_SANDBOX", "CLAUDECODE", "DATABASE_URL"):
        assert k not in env, k


def test_link_cmd_env_is_the_notify_rule_but_keeps_the_ssh_agent():
    """ipc_proxy can't import amdx: its copy of the rule must say what amdx's says, name for name, except
    LINK_CMD_ENV_KEEP (the ssh-agent, the security-key middleware) and the proxy settings' values."""
    names = ("SSH_SK_PROVIDER", "SSH_SK_HELPER", *GIT_CONFIG_ENV, "GIT_CONFIG_GLOBAL", "KSSHASKPASS",
             *NOTIFY_NEWLY_DROPPED, *NOTIFY_WORD_IN_PART, *NOTIFY_DELTA3_DROPPED,
             *NOTIFY_KEPT, *SECRETS, *LINK_PERSON, "PATH", "CLAUDE_CONFIG_DIR", "XAI_REGION", "GROK_HOME", "CODEX_HOME",
             "a4sx_session", "Anthropic_Base_Url", "EMIT_TOKEN_FILE", "MISE_GITHUB_TOKEN")
    for k in names:
        for v in ("plain", *SECRET_URL_VALUES, *KEPT_URL_VALUES.values()):
            got, want = ipc.link_cmd_env({k: v}), amdx._notify_cmd_env({k: v})
            if k in ipc.LINK_CMD_ENV_KEEP or k.upper() in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
                assert got == {k: v}
            else:
                assert got == want, (k, v)
    assert ipc.LINK_CMD_ENV_KEEP == ("SSH_AUTH_SOCK", "SSH_SK_PROVIDER", "SSH_SK_HELPER")
    assert ipc.LINK_CMD_ENV_DROP == amdx.NOTIFY_CMD_ENV_DROP
    assert ipc.LINK_CMD_ENV_DROP_NAMES == amdx.NOTIFY_CMD_ENV_DROP_NAMES
    assert ipc.LINK_CMD_ENV_DROP_GIT_CONFIG == amdx.NOTIFY_CMD_ENV_DROP_GIT_CONFIG
    assert (ipc.LINK_SECRET_NAME_WORDS, ipc.LINK_SECRET_NAME_PARTS, ipc.LINK_SECRET_NAME_PWD_KEEP,
            ipc.LINK_SECRET_NAME_SUFFIXES, ipc.LINK_SECRET_NAME_SUFFIX_KEEP, ipc.LINK_SECRET_NAMES,
            ipc.LINK_SECRET_NAME_PREFIXES) == (
        amdx.SECRET_NAME_WORDS, amdx.SECRET_NAME_PARTS, amdx.SECRET_NAME_PWD_KEEP, amdx.SECRET_NAME_SUFFIXES,
        amdx.SECRET_NAME_SUFFIX_KEEP, amdx.SECRET_NAMES, amdx.SECRET_NAME_PREFIXES)
    assert ipc.LINK_SECRET_VALUE_URL_RE.pattern == amdx.SECRET_VALUE_URL_RE.pattern


# --- --notify-cmd: the person's command, their env less a4sx's and secret-shaped variables 

def test_notify_cmd_keeps_the_person_s_env_less_secrets(person):
    import subprocess
    for k, v in {"NTFY_TOPIC": "alerts", "MAILRC": "/home/p/.mailrc", "DISPLAY": ":0", "KUBECONFIG": "/home/p/.kube",
                 "OPENAI_API_KEY": "o", "CLAUDE_CODE_OAUTH_TOKEN": "c", "NTFY_TOKEN": "tk", "SMTP_PASSWORD": "pw",
                 "AGENT_MDX_SESSION": "s", "EMIT_TOKEN_FILE": "/x", "XAI_API_KEY": "x"}.items():
        person.setenv(k, v)
    rec = _Rec(types.SimpleNamespace(returncode=0, stdout="", stderr=""))
    person.setattr(subprocess, "run", rec)
    assert amdx._Guard._notify(types.SimpleNamespace(notify_cmd="ntfy publish alerts"), "ask: hi") is True
    (argv, env), = rec.calls
    assert argv == ["ntfy", "publish", "alerts"]
    _no_secret(env)
    for k in ("OPENAI_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "NTFY_TOKEN", "SMTP_PASSWORD", "AGENT_MDX_SESSION",
              "EMIT_TOKEN_FILE", "XAI_API_KEY"):
        assert k not in env, k
    for k in ("PATH", "HOME", "LANG", "XDG_RUNTIME_DIR", "NTFY_TOPIC", "MAILRC", "DISPLAY", "KUBECONFIG"):
        assert env[k] == os.environ[k], k


#: the review's decision (a): names the review found slipping through, now dropped for --notify-cmd
NOTIFY_NEWLY_DROPPED = ("GITHUB_PAT", "AZDO_PAT", "PAT", "SMTP_PASS", "MYSQL_PWD", "GPG_PASSPHRASE", "KEYCHAIN_PW",
                        "AUTH_HEADER", "API_BEARER", "COOKIE", "SESSION_COOKIE", "SENTRY_DSN", "SLACK_WEBHOOK_URL",
                        "STRIPE_SK", "KEY", "DOCKER_AUTH_CONFIG", "NTFY_AUTH", "CLAUDECODE", "IS_SANDBOX",
                        "ACCESSTOKEN", "SSH_AUTH_SOCK")
#: each secret word inside a longer name part, and each secret part (as already caught before review 1, and more)
NOTIFY_WORD_IN_PART = ("OAUTHTOKEN", "CLIENTSECRET", "MAILPASSWORD", "LDAPPASSWD", "GPGPASSPHRASE", "JIRACREDENTIALS",
                       "SERVICEAPIKEY", "APIBEARER", "SESSIONCOOKIE", "SLACKWEBHOOK")
#: #2950 delta review 3: new secret parts, parts ending in KEY/PASS/AUTH, the password managers' session names
NOTIFY_DELTA3_DROPPED = ("CI_JOB_JWT", "CI_JOB_JWT_V2", "JWT", "OTP", "TOTP_SEED", "HMAC", "APP_HMAC", "SALT",
                         "HASH_SALT", "GITLAB_PRIVATE", "SIGNING", "APP_SIGNING", "AWS_CREDS", "DB_CREDS",
                         "AUTHORIZATION", "HTTP_AUTHORIZATION", "PROXY_AUTHORIZATION", "TS_AUTHKEY", "PRIVATEKEY",
                         "SSHKEY", "LICENSEKEY", "MINIO_ACCESSKEY", "SMTPPASS", "DBPASS", "SSHPASS", "GH_OAUTH",
                         "BW_SESSION", "BW_CLIENTSECRET", "OP_SESSION_my", "OP_SESSION_team_x")
#: not secrets, though a word in them looks like one: kept
NOTIFY_KEPT = {"PWD": "/home/p", "OLDPWD": "/tmp", "PATHEXT": ".EXE", "XAUTHORITY": "/home/p/.Xauthority",
               "KEYBOARD": "de", "SKIP_X": "1", "PASSTHROUGH": "1", "SHELL": "/bin/bash",
               "SSH_ASKPASS": "/usr/bin/ksshaskpass", "GIT_ASKPASS": "/usr/bin/ksshaskpass", "SUDO_ASKPASS": "/x",
               "XDG_SESSION_TYPE": "wayland", "XDG_SESSION_ID": "3", "DESKTOP_SESSION": "hyprland",
               "SESSION_MANAGER": "local/box:@/tmp/.ICE-unix/1", "OP_ACCOUNT": "my", "BW_URL": "https://vault.example"}


@pytest.mark.parametrize("name", NOTIFY_NEWLY_DROPPED + NOTIFY_WORD_IN_PART + NOTIFY_DELTA3_DROPPED)
def test_notify_cmd_drops_every_newly_secret_shaped_name(name):
    base = {"PATH": "/usr/bin", "HOME": "/home/p", name: "v", name.lower(): "v"}
    env = amdx._notify_cmd_env(base)
    assert name not in env and name.lower() not in env and env["PATH"] == "/usr/bin"


#: other agents' and a4sx's variables that are no secret by name: dropped by prefix, in any case
NOTIFY_PREFIX_DROPPED = ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GROK_HOME", "XAI_REGION", "OPENAI_BASE_URL",
                         "ANTHROPIC_BASE_URL", "A4SX_CONFIG", "AGENT_MDX_HOME", "POLARIS_HOME", "AMDX_HINTS",
                         "a4sx_session", "Anthropic_Base_Url", "claude_config_dir", "Xai_Region")


@pytest.mark.parametrize("name", NOTIFY_PREFIX_DROPPED)
def test_notify_cmd_drops_a4sx_s_and_other_agents_prefixes_in_any_case(name):
    assert not amdx._secret_shaped_name(name)   # only the prefix drops it
    assert amdx._notify_cmd_env({"HOME": "/home/p", name: "v"}) == {"HOME": "/home/p"}


def test_notify_cmd_keeps_names_that_only_look_like_one():
    assert amdx._notify_cmd_env(dict(NOTIFY_KEPT)) == NOTIFY_KEPT


#: a URL whose userinfo carries a secret: a password (any scheme), or any userinfo on http(s); anywhere in the value
SECRET_URL_VALUES = ("postgres://u:pw@db/x", "redis://:pw@cache:6379", "http://u:pw@proxy:3128",
                     "socks5h://u:pw@proxy:1080", "https://ghp_x@github.com/o/r.git", "HTTP://TOKEN@host/",
                     "git+https://tok@github.com/o/r", "curl -sS https://u:pw@api.example/x",
                     "postgres://u:@db/x")   # an empty password still marks a credential
#: a user name alone is no secret: kept (ssh links, podman/docker remotes, a jump host in an ssh command line)
KEPT_URL_VALUES = {"DOCKER_HOST": "ssh://user@host", "CONTAINER_HOST": "ssh://core@10.0.0.5:22/run/podman.sock",
                   "GIT_SSH_COMMAND": "ssh -o ProxyJump=ssh://jump@host", "ALL_PROXY": "socks5h://u@proxy:1080",
                   "REPO": "ssh://git@github.com/o/r.git", "PLAIN_URL": "https://db.example/x",
                   "DOCKER_SOCK": "unix:///run/docker.sock"}


@pytest.mark.parametrize("value", SECRET_URL_VALUES)
@pytest.mark.parametrize("name", ["DATABASE_URL", "REDIS_URL", "HTTPS_PROXY", "MY_SETTING"])
def test_notify_cmd_drops_any_value_that_is_a_url_with_userinfo(name, value):
    env = amdx._notify_cmd_env({"HOME": "/home/p", name: value, "PLAIN_URL": "https://db.example/x"})
    assert name not in env and env == {"HOME": "/home/p", "PLAIN_URL": "https://db.example/x"}


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"])
def test_the_link_keeps_a_proxy_with_credentials_notify_drops_it(name):
    """The link's command needs the proxy to connect (as a system helper, _helper_env); notify still drops it."""
    base = {"HOME": "/home/p", name: "http://u:pw@proxy:3128", "DATABASE_URL": "postgres://u:pw@db/x"}
    assert ipc.link_cmd_env(dict(base)) == {"HOME": "/home/p", name: "http://u:pw@proxy:3128"}
    assert amdx._notify_cmd_env(dict(base)) == {"HOME": "/home/p"}


#: git's environment config: one unit, all dropped (a KEY_<n> alone gone breaks every git: "missing config key")
GIT_CONFIG_ENV = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraheader",
                  "GIT_CONFIG_VALUE_0": "Authorization: Bearer x", "git_config_value_1": "y",
                  "GIT_CONFIG_PARAMETERS": "'http.extraheader'='Authorization: Bearer x'"}


def test_git_s_environment_config_goes_as_one_unit_for_notify_and_the_link():
    base = {**GIT_CONFIG_ENV, "HOME": "/home/p", "GIT_CONFIG_GLOBAL": "/home/p/.gitconfig", "GIT_CONFIG_NOSYSTEM": "1"}
    want = {"HOME": "/home/p", "GIT_CONFIG_GLOBAL": "/home/p/.gitconfig", "GIT_CONFIG_NOSYSTEM": "1"}
    assert amdx._notify_cmd_env(dict(base)) == want
    assert ipc.link_cmd_env(dict(base)) == want


def test_askpass_is_kept_only_as_a_whole_name_part():
    """SSH_ASKPASS, GIT_ASKPASS: the part IS ASKPASS. A part merely ending in it (KSSHASKPASS) ends in PASS: dropped."""
    for f in (amdx._notify_cmd_env, ipc.link_cmd_env):
        assert f({"SSH_ASKPASS": "/x", "GIT_ASKPASS": "/x", "KSSHASKPASS": "/x", "MY_KSSHASKPASS": "/x"}) == {
            "SSH_ASKPASS": "/x", "GIT_ASKPASS": "/x"}


@pytest.mark.parametrize("name", ["SSH_SK_PROVIDER", "SSH_SK_HELPER"])
def test_the_link_keeps_openssh_security_key_middleware_notify_drops_it(name):
    assert ipc.link_cmd_env({name: "/usr/lib/x.so"}) == {name: "/usr/lib/x.so"}
    assert amdx._notify_cmd_env({name: "/usr/lib/x.so"}) == {}


def test_a_user_name_alone_in_a_url_is_kept_by_notify_and_the_link():
    assert amdx._notify_cmd_env(dict(KEPT_URL_VALUES)) == KEPT_URL_VALUES
    assert ipc.link_cmd_env(dict(KEPT_URL_VALUES)) == KEPT_URL_VALUES


# --- the smaller system tools 

def _which_only(person, *names):
    import shutil
    person.setattr(shutil, "which", lambda c, path=None: "/usr/bin/" + c if c in names else None)


def test_keyring_secret_tool_gets_a_helper_env_with_the_session_bus(person):
    import subprocess
    person.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    person.setattr(sys, "platform", "linux")
    _which_only(person, "secret-tool")
    rec = _Rec(types.SimpleNamespace(returncode=0, stdout="the-key\n", stderr=""))
    person.setattr(subprocess, "run", rec)
    assert amdx._resolve_key_ref("keyring:acct") == "the-key"
    (argv, env), = rec.calls
    assert argv[0] == "secret-tool"
    _no_secret(env)
    assert env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus"
    assert env["XDG_RUNTIME_DIR"] == BASICS["XDG_RUNTIME_DIR"] and env["HOME"] == BASICS["HOME"]


@pytest.mark.parametrize("site", ["qrencode", "bwrap", "keychain", "ps", "ioreg", "taskkill"])
def test_small_system_tools_get_a_helper_env(person, site):
    import subprocess
    out = {"qrencode": "##\n", "ps": "", "ioreg": '"IOPlatformUUID" = "0123456789ABCDEF0123"'}.get(site, "")
    rec = _Rec(types.SimpleNamespace(returncode=0, stdout=out, stderr=""))
    person.setattr(subprocess, "run", rec)
    if site == "qrencode":
        _which_only(person, "qrencode")
        assert amdx._qr_lines("https://x") == ["##"]
    elif site == "bwrap":
        _which_only(person, "bwrap")
        assert amdx._bwrap_ok() is True
    elif site == "keychain":
        assert amdx._claude_keychain_has("Claude Code-credentials") is True
    elif site == "ps":
        assert amdx._host_test_pass_mac_snapshot() == {}
    elif site == "ioreg":
        person.setattr(amdx, "pf_win", lambda: False)
        person.setattr(amdx, "pf_mac", lambda: True)
        assert amdx._host_test_pass_machine_id() == "0123456789abcdef0123"
    else:
        person.setattr(amdx, "pf_win", lambda: True)
        amdx._claude_kill_tree(types.SimpleNamespace(pid=4242, kill=lambda: None, wait=lambda *a, **k: 0,
                                                     stdout=None, stderr=None))
    (argv, env), = rec.calls
    _no_secret(env)
    assert env["PATH"] == BASICS["PATH"] and env["HOME"] == BASICS["HOME"] and env["LANG"] == BASICS["LANG"]
