"""`a4sx mesh`: the owner's local flow list for the ipc-proxy (island flows.json).

Flows bind to aids, writers hold flock + atomic rename and bump `rev`, an unparseable file is never
overwritten (proxies read it as deny-all), and `mesh allow` refuses inside an agent harness so an
agent cannot grant itself peers through its own shell.
"""
from __future__ import annotations

import calendar
import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

CLI = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
HARNESS_VARS = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS")


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


def _env(home, **extra):
    env = {k: v for k, v in os.environ.items() if k not in HARNESS_VARS and not k.startswith(("A4SX_", "AMDX_"))}
    env.update(HOME=str(home), XDG_STATE_HOME=str(home / "state"), XDG_RUNTIME_DIR=str(home / "run"))
    env.pop("XDG_CONFIG_HOME", None)
    env["A4SX_MESH_TEST_CREATE_IDENTITY"] = "1"
    env.update(extra)
    for k, v in list(env.items()):
        if v is None:
            del env[k]
    return env


def run(home, *args, check=True, **extra):
    p = subprocess.run([sys.executable, str(CLI), "mesh", *args], env=_env(home, **extra),
                       capture_output=True, text=True, timeout=60)
    if check and p.returncode != 0:
        raise AssertionError(f"exit {p.returncode}\nstdout: {p.stdout}\nstderr: {p.stderr}")
    return p


def flows_doc(home):
    mesh = home / ".config" / "a4sx" / "mesh"
    isl = (mesh / "default-island").read_text().strip()
    return isl, json.loads((mesh / isl / "flows.json").read_text())


def ident(home, name):
    return json.loads((home / "state" / "a4sx" / "agents" / name / "identity.json").read_text())


def test_allow_creates_island_identity_bound_flow(home):
    out = run(home, "allow", "alice", "bob", "--replies", "allowed", "--create-identity").stdout
    assert "allowed alice -> bob" in out
    isl, doc = flows_doc(home)
    assert isl.startswith("isl-") and len(isl) == 10
    assert doc["version"] == 1 and doc["rev"] == 1
    (f,) = doc["flows"]
    assert f["from_aid"] == ident(home, "alice")["aid"] and f["to_aid"] == ident(home, "bob")["aid"]
    assert (f["direction"], f["replies"]) == ("one-way", "allowed")
    assert f["id"].startswith("f-")
    mode = (home / ".config" / "a4sx" / "mesh" / isl / "flows.json").stat().st_mode & 0o777
    assert mode == 0o600


def test_unknown_agent_is_a_clear_error(home):
    p = run(home, "allow", "alice", "bob", check=False)
    assert p.returncode != 0 and "launch alice once first (a4sx launch --ipc-proxy --as alice)" in p.stderr


def test_create_identity_needs_the_test_env_var(home):
    p = run(home, "allow", "alice", "bob", "--create-identity", check=False, A4SX_MESH_TEST_CREATE_IDENTITY=None)
    assert p.returncode != 0 and "launch alice once first" in p.stderr
    assert not (home / "state" / "a4sx" / "agents" / "alice").exists()


@pytest.mark.parametrize("var,val", [("CLAUDECODE", "1"), ("CLAUDE_CODE_ENTRYPOINT", "cli"), ("A4SX_HARNESS", "1")])
def test_allow_refused_inside_a_harness_but_deny_works(home, var, val):
    run(home, "allow", "alice", "bob", "--create-identity")
    p = run(home, "allow", "bob", "alice", "--create-identity", check=False, **{var: val})
    assert p.returncode != 0 and "inside an agent harness" in p.stderr and var in p.stderr
    _, doc = flows_doc(home)
    assert doc["rev"] == 1
    d = run(home, "deny", "alice", "bob", **{var: val})
    assert "removed" in d.stdout
    _, doc = flows_doc(home)
    assert doc["flows"] == [] and doc["rev"] == 2


def test_island_new_refused_inside_harness(home):
    p = run(home, "island", "new", check=False, CLAUDECODE="1")
    assert p.returncode != 0


def test_concurrent_writers_lose_no_update(home):
    names = [f"a{i}" for i in range(12)]
    for n in names:
        run(home, "allow", n, "hub", "--create-identity")  # creates identities + island
    run(home, "deny", "--id", "nope")  # leave flows as they are, rev bumps
    _, before = flows_doc(home)
    procs = [subprocess.Popen([sys.executable, str(CLI), "mesh", "allow", "hub", n, "--both"],
                              env=_env(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE) for n in names]
    for p in procs:
        assert p.wait(timeout=60) == 0, p.stderr.read()
    _, doc = flows_doc(home)
    assert doc["rev"] == before["rev"] + len(names)
    hub = ident(home, "hub")["aid"]
    both = {f["to_aid"] for f in doc["flows"] if f["from_aid"] == hub and f["direction"] == "both"}
    assert both == {ident(home, n)["aid"] for n in names}


def test_unparseable_file_is_refused_not_overwritten(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, _ = flows_doc(home)
    path = home / ".config" / "a4sx" / "mesh" / isl / "flows.json"
    path.write_text("{ this is not json")
    p = run(home, "allow", "bob", "alice", check=False)
    assert p.returncode != 0 and "Nothing was changed: " in p.stderr
    assert path.read_text() == "{ this is not json"
    lst = run(home, "flows", check=False)
    assert lst.returncode == 1 and "deny-all" in lst.stderr


def test_invalid_shape_is_refused_too(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, doc = flows_doc(home)
    doc["flows"][0]["direction"] = "sideways"
    path = home / ".config" / "a4sx" / "mesh" / isl / "flows.json"
    path.write_text(json.dumps(doc))
    p = run(home, "deny", "alice", "bob", check=False)
    assert p.returncode != 0 and "Nothing was changed: " in p.stderr


def test_wildcard_one_side_only_with_warning(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    p = run(home, "allow", "*", "bob")
    assert "covers agents that join" in p.stderr
    _, doc = flows_doc(home)
    assert any(f["from_aid"] == "*" and f["to_aid"] == ident(home, "bob")["aid"] for f in doc["flows"])
    p = run(home, "allow", "*", "*", check=False)
    assert p.returncode != 0 and "one side only" in p.stderr


def test_deny_warns_when_a_wildcard_still_allows(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    run(home, "allow", "*", "bob")
    p = run(home, "deny", "alice", "bob")
    # v0.4 §23.2: the wildcard flow stays, but the deny entry for exactly this pair beats it
    assert "removed" in p.stdout and "stays, but the deny wins" in p.stderr and "denied d-" in p.stdout
    (d,) = flows_doc(home)[1]["denies"]
    assert (d["from_name"], d["to_name"]) == ("alice", "bob")
    wid = next(f["id"] for f in flows_doc(home)[1]["flows"] if f["from_aid"] == "*")
    run(home, "deny", "--id", wid)
    assert flows_doc(home)[1]["flows"] == []


def test_deny_of_a_both_flow_keeps_the_other_direction(home):
    run(home, "allow", "alice", "bob", "--both", "--create-identity")
    p = run(home, "deny", "alice", "bob")
    assert "narrowed" in p.stdout
    (f,) = flows_doc(home)[1]["flows"]
    assert (f["from_name"], f["to_name"], f["direction"], f["replies"]) == ("bob", "alice", "one-way", "none")


def test_for_sets_expiry_and_list_marks_expired(home):
    run(home, "allow", "alice", "bob", "--for", "2h", "--create-identity")
    isl, doc = flows_doc(home)
    exp = calendar.timegm(time.strptime(doc["flows"][0]["expires"], "%Y-%m-%dT%H:%M:%SZ"))
    assert 7000 < exp - time.time() <= 7200
    assert "until " in run(home, "flows").stdout
    doc["flows"][0]["expires"] = "2020-01-01T00:00:00Z"
    (home / ".config" / "a4sx" / "mesh" / isl / "flows.json").write_text(json.dumps(doc))
    assert "EXPIRED 2020-01-01T00:00:00Z" in run(home, "flows").stdout


@pytest.mark.parametrize("bad", ["0d", "3y", "abc", "-1h"])
def test_bad_duration(home, bad):
    p = run(home, "allow", "alice", "bob", f"--for={bad}", "--create-identity", check=False)
    assert p.returncode != 0 and "--for wants a duration" in p.stderr


def test_replace_same_pair_and_list(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    run(home, "allow", "alice", "bob", "--replies", "allowed", "--note", "pairing")
    _, doc = flows_doc(home)
    assert len(doc["flows"]) == 1 and doc["flows"][0]["replies"] == "allowed" and doc["rev"] == 2
    out = run(home, "flows").stdout
    assert "alice -> bob" in out and "replies:allowed" in out and "# pairing" in out and "rev 2" in out


def test_self_flow_and_bad_names_refused(home):
    assert "does not need a flow" in run(home, "allow", "alice", "alice", "--create-identity", check=False).stderr
    assert "invalid agent name" in run(home, "allow", "Alice!", "bob", "--create-identity", check=False).stderr


def test_island_from_config_and_other_island_identity(home):
    cfg = home / ".config" / "a4sx"
    cfg.mkdir(parents=True)
    (cfg / "config.json").write_text(json.dumps({"version": 1, "ipc": {"island": "isl-abc123"}}))
    run(home, "allow", "alice", "bob", "--create-identity")
    assert json.loads((cfg / "mesh" / "isl-abc123" / "flows.json").read_text())["rev"] == 1
    assert run(home, "island").stdout.strip() == "isl-abc123"
    p = run(home, "allow", "alice", "bob", "--island", "isl-zzz999", check=False)
    assert p.returncode != 0 and "belongs to island" in p.stderr


def test_peers_reads_registry_and_checks_liveness(home, tmp_path):
    run(home, "allow", "alice", "bob", "--create-identity")
    reg = tmp_path / "reg"
    reg.mkdir(mode=0o700)
    s = open(f"/proc/{os.getpid()}/stat").read()
    me = s[s.rindex(")") + 2:].split(" ")[19]
    (reg / "p-live.json").write_text(json.dumps({"v": 1, "proxy_id": "p-live", "name": "alice", "pid": os.getpid(),
                                                  "proc_start": me}))
    (reg / "p-old.json").write_text(json.dumps({"v": 1, "proxy_id": "p-old", "name": "bob", "pid": os.getpid(),
                                                 "proc_start": "1"}))
    out = run(home, "flows", "--running", "--registry", str(reg)).stdout
    lines = {ln.split()[0]: ln.split()[-1] for ln in out.splitlines()[1:]}
    assert lines == {"alice": "live", "bob": "stale"}
    assert sorted(p.name for p in reg.iterdir()) == ["p-live.json", "p-old.json"]


@pytest.mark.parametrize("bad", ["..", "...", ".hidden", "-x", "a/b", "../etc", "A", "x" * 49, ""])
def test_traversal_and_bad_names_refused(home, bad):
    p = run(home, "allow", bad, "bob", "--create-identity", check=False)
    assert p.returncode != 0
    assert not (home / "state" / "a4sx" / "etc").exists()
    p = run(home, "allow", "alice", "bob", "--island", bad, "--create-identity", check=False)
    assert p.returncode != 0


def _write_ident(home, name, aid):
    d = home / "state" / "a4sx" / "agents" / name
    d.mkdir(parents=True, mode=0o700)
    (d / "identity.json").write_text(json.dumps({"v": 1, "aid": aid, "name": name}))


@pytest.mark.parametrize("aid", ["*", "I" + "a" * 42, "J" + "a" * 43, "I" + "a" * 42 + "/", 7])
def test_bad_aid_in_identity_file_refused(home, aid):
    run(home, "island")  # nothing created
    _write_ident(home, "alice", aid)
    _write_ident(home, "bob", "I" + "b" * 43)
    p = run(home, "allow", "alice", "bob", check=False)
    assert p.returncode != 0 and "invalid identity file for 'alice'" in p.stderr


def test_huge_for_refused(home):
    p = run(home, "allow", "alice", "bob", "--for", "367d", "--create-identity", check=False)
    assert p.returncode != 0 and "at most 366d" in p.stderr
    p = run(home, "allow", "alice", "bob", "--for", "99999999w", "--create-identity", check=False)
    assert p.returncode != 0
    run(home, "allow", "alice", "bob", "--for", "366d", "--create-identity")


def test_hand_written_far_expiry_shape_is_validated_before_write(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, doc = flows_doc(home)
    doc["flows"][0]["expires"] = "99999-01-01T00:00:00Z"
    (home / ".config" / "a4sx" / "mesh" / isl / "flows.json").write_text(json.dumps(doc))
    p = run(home, "allow", "bob", "alice", check=False)
    assert p.returncode != 0 and "Nothing was changed: " in p.stderr


def test_island_creation_race_gives_one_island(home):
    procs = [subprocess.Popen([sys.executable, str(CLI), "mesh", "allow", f"a{i}", f"b{i}", "--create-identity"],
                              env=_env(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE) for i in range(8)]
    for p in procs:
        assert p.wait(timeout=60) == 0, p.stderr.read()
    isl, doc = flows_doc(home)
    assert len(doc["flows"]) == 8 and doc["rev"] == 8
    assert sorted(x.name for x in (home / ".config" / "a4sx" / "mesh").iterdir()) == ["default-island", isl]


def test_symlinked_or_open_mesh_dir_refused(home, tmp_path):
    cfg = home / ".config" / "a4sx"
    cfg.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (cfg / "mesh").symlink_to(elsewhere)
    p = run(home, "allow", "alice", "bob", "--create-identity", check=False)
    assert p.returncode != 0 and "refusing" in p.stderr and list(elsewhere.iterdir()) == []
    (cfg / "mesh").unlink()
    (cfg / "mesh").mkdir(mode=0o755)
    os.chmod(cfg / "mesh", 0o755)
    p = run(home, "allow", "alice", "bob", "--create-identity", check=False)
    assert p.returncode != 0 and "mode 0700" in p.stderr


def test_open_registry_dir_refused_in_peers(home, tmp_path):
    run(home, "allow", "alice", "bob", "--create-identity")
    reg = tmp_path / "reg"
    reg.mkdir()
    os.chmod(reg, 0o777)
    p = run(home, "flows", "--running", "--registry", str(reg), check=False)
    assert p.returncode != 0 and "refusing" in p.stderr


def test_no_duplicate_pair_after_narrowing(home):
    run(home, "allow", "alice", "bob", "--both", "--create-identity")
    run(home, "allow", "bob", "alice", "--replies", "allowed")  # replaces nothing: different pair key
    run(home, "deny", "alice", "bob")
    flows = flows_doc(home)[1]["flows"]
    pairs = [(f["from_name"], f["to_name"]) for f in flows]
    assert len(pairs) == len(set(pairs)) == 1
    assert flows[0]["replies"] == "allowed"  # the explicit grant wins over the narrowed copy


def test_still_allowed_warning_ignores_expired(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    run(home, "allow", "*", "bob")
    isl, doc = flows_doc(home)
    for f in doc["flows"]:
        if f["from_aid"] == "*":
            f["expires"] = "2020-01-01T00:00:00Z"
    (home / ".config" / "a4sx" / "mesh" / isl / "flows.json").write_text(json.dumps(doc))
    p = run(home, "deny", "alice", "bob")
    assert "removed" in p.stdout and "still allowed" not in p.stderr


def test_control_characters_stripped_from_output(home, tmp_path):
    run(home, "allow", "alice", "bob", "--create-identity")
    reg = tmp_path / "reg"
    reg.mkdir(mode=0o700)
    (reg / "p-x.json").write_text(json.dumps({"proxy_id": "p-\x1b[2Jx", "name": "evil\x1b]0;pwn\x07", "pid": 1,
                                               "proc_start": "0"}))
    out = run(home, "flows", "--running", "--registry", str(reg)).stdout
    assert "\x1b" not in out and "\x07" not in out and "evil" in out


def test_deny_without_island_creates_nothing(home):
    p = run(home, "deny", "alice", "bob")
    assert "no island yet" in p.stdout
    assert not (home / ".config" / "a4sx" / "mesh").exists()


def test_old_755_mesh_dir_gets_a_chmod_hint(home):
    (home / ".config" / "a4sx" / "mesh").mkdir(parents=True)
    os.chmod(home / ".config" / "a4sx" / "mesh", 0o755)
    p = run(home, "allow", "alice", "bob", "--create-identity", check=False)
    assert p.returncode != 0 and "chmod 700" in p.stderr


def test_symlinked_lock_is_a_clean_refusal(home, tmp_path):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, _ = flows_doc(home)
    lock = home / ".config" / "a4sx" / "mesh" / isl / "flows.lock"
    lock.unlink()
    target = tmp_path / "target"
    lock.symlink_to(target)
    p = run(home, "allow", "bob", "alice", check=False)
    assert p.returncode != 0 and "refusing" in p.stderr and "Traceback" not in p.stderr
    assert not target.exists()


def test_symlinked_agent_dir_is_not_an_identity(home, tmp_path):
    run(home, "allow", "alice", "bob", "--create-identity")
    agents = home / "state" / "a4sx" / "agents"
    real = tmp_path / "real-carol"
    real.mkdir(mode=0o700)
    (real / "identity.json").write_text((agents / "alice" / "identity.json").read_text().replace('"alice"', '"carol"'))
    (agents / "carol").symlink_to(real)
    p = run(home, "allow", "alice", "carol", check=False, A4SX_MESH_TEST_CREATE_IDENTITY=None)
    assert p.returncode != 0 and "carol" in p.stderr
    assert all(f["to_name"] != "carol" for f in flows_doc(home)[1]["flows"])


def test_deny_leaves_preexisting_pairs_alone_and_reports_superseded(home):
    run(home, "allow", "alice", "bob", "--both", "--create-identity")
    run(home, "allow", "carol", "dave", "--create-identity")
    isl, doc = flows_doc(home)
    path = home / ".config" / "a4sx" / "mesh" / isl / "flows.json"
    dup = dict(next(f for f in doc["flows"] if f["from_name"] == "carol"), id="f-dup00001")
    doc["flows"].append(dup)
    path.write_text(json.dumps(doc))
    run(home, "allow", "bob", "alice", "--replies", "allowed")
    p = run(home, "deny", "alice", "bob")
    assert "narrowed" not in p.stdout and "already covered" in p.stdout
    flows = flows_doc(home)[1]["flows"]
    assert sum(1 for f in flows if (f["from_name"], f["to_name"]) == ("carol", "dave")) == 2


def test_mesh_island_follows_a4sx_config_and_config_flag(home, tmp_path):
    cfg = tmp_path / "elsewhere.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"island": "isl-fromcfg"}}))
    run(home, "allow", "alice", "bob", "--create-identity", A4SX_CONFIG=str(cfg))
    assert (home / ".config" / "a4sx" / "mesh" / "isl-fromcfg" / "flows.json").exists()
    cfg2 = tmp_path / "other.json"
    cfg2.write_text(json.dumps({"version": 1, "ipc": {"island": "isl-viaflag"}}))
    p = subprocess.run([sys.executable, str(CLI), "mesh", "--config", str(cfg2), "allow", "carol", "dave",
                        "--create-identity"], env=_env(home), capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert (home / ".config" / "a4sx" / "mesh" / "isl-viaflag" / "flows.json").exists()


def _fake_aid(i):
    return "I" + f"{i:043d}"


def test_many_explicit_pairs_get_a_wildcard_hint(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, doc = flows_doc(home)
    me = ident(home, "alice")["aid"]
    doc["flows"] += [{"id": f"f-{i:08x}", "from_aid": me, "to_aid": _fake_aid(i), "direction": "one-way",
                      "replies": "none"} for i in range(40)]
    (home / ".config" / "a4sx" / "mesh" / isl / "flows.json").write_text(json.dumps(doc))
    p = run(home, "allow", "alice", "carol", "--create-identity")
    assert "explicit flows" in p.stderr and "'*'" in p.stderr


def test_few_pairs_get_no_hint(home):
    p = run(home, "allow", "alice", "bob", "--create-identity")
    assert "explicit flows" not in p.stderr


def test_a_write_past_the_size_limit_is_refused(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    isl, doc = flows_doc(home)
    path = home / ".config" / "a4sx" / "mesh" / isl / "flows.json"
    filler = {"id": "f-00000000", "from_aid": _fake_aid(1), "to_aid": _fake_aid(2), "direction": "one-way",
              "replies": "none", "note": "n" * 190}
    per = len(json.dumps(filler, indent=1)) + 3
    n = (16 << 20) // per + 10
    doc["flows"] += [dict(filler, id=f"f-{i:08x}", to_aid=_fake_aid(i + 3)) for i in range(n)]
    body = json.dumps(doc)
    assert len(body) < 16 << 20          # readable now (compact), but rewritten with indent it would not fit
    path.write_text(body)
    p = run(home, "allow", "alice", "carol", "--create-identity", check=False)
    assert p.returncode != 0 and "MiB" in p.stderr
    assert json.loads(path.read_text())["rev"] == doc["rev"]   # the file was left as it was
