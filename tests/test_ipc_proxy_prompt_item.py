"""The harness's permission question as an item (mesh-registry §34.21.4, sort `tool`; §34.21.8): what goes to the person's devices, what
stays at the computer, and what can only be refused from a device. Pure functions."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tests.test_ipc_proxy_human_chat_c1 import ipc
from tests.vectors import make_human_cell_prompts as make

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the paths and programs of a Unix shell")
V = json.loads((Path(__file__).parent / "vectors" / "human-cell-prompts.json").read_text(encoding="utf-8"))
HOME, CWD = V["home"], "/home/ck/shop"


@pytest.fixture(autouse=True)
def ordinary_path(monkeypatch):
    """`runs_file` asks where a program lies. A wrapper of this machine in front of the system's own must not change the answer."""
    monkeypatch.setenv("PATH", "/usr/bin:/bin")


def item(tool="Bash", tool_input=None, **kw):
    kw = {"mode": "default", "cwd": CWD, "home": HOME, **V["place"], "frame_max": V["frame_max"], **kw}
    return ipc.hc_prompt_item(tool, {"command": "ls"} if tool_input is None else tool_input, **kw)


def why(*a, **kw):
    with pytest.raises(ipc.HcRefused) as e:
        item(*a, **kw)
    return e.value.step


def given(x):
    """The example's input; a long text is written there as what it repeats."""
    i = x["input"]
    ti = {k: v["start"] + v["then"] * v["times"] if isinstance(v, dict) and "times" in v else v for k, v in i["tool_input"].items()}
    return i["tool_name"], ti, {"mode": i["permission_mode"], "cwd": i["cwd"]}


# --- the shared examples --------------------------------------------------------------------------------------------------------
def test_the_file_is_what_the_generator_writes():
    assert make.build() == V


@pytest.mark.parametrize("x", V["items"], ids=lambda x: x["what"])
def test_every_example_becomes_its_item(x):
    tool, ti, kw = given(x)
    got = item(tool, ti, **kw)
    assert got == x["item"] and ipc.hc_item_sha256(got) == x["item_sha256"]
    assert {"grants": got["grants"], "only_no": got["only_no"]} in V["pairs"]
    assert ipc.hc_item_takes_yes(got) is (got["only_no"] == "")


@pytest.mark.parametrize("x", V["no_item"], ids=lambda x: x["what"])
def test_what_stays_at_the_computer(x):
    tool, ti, kw = given(x)
    assert why(tool, ti, **kw, harness=x["harness"]) == x["why"]


@pytest.mark.parametrize("x", V["ends"], ids=lambda x: x["what"])
def test_until_when_a_device_can_answer(x):
    assert ipc.hc_prompt_end(V["now"], x["waits_until"], x["subagent"]) == x["hold_exp"]


def test_the_end_is_a_whole_second_before_the_real_one():
    assert ipc.hc_prompt_end(1000, 1100.9) == 1095


# --- which tools -----------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", ["default", "acceptEdits", "plan", "bypassPermissions", "dontAsk", "auto", "", None])
@pytest.mark.parametrize("tool", ["NotebookEdit", "ExitPlanMode", "EnterPlanMode", "AskUserQuestion", "Skill", "Task", "bash", "Bash ", "", None, 1])
def test_a_plan_choices_and_unknown_tools_get_no_decision_in_any_mode(tool, mode):
    assert ipc.hc_prompt_asks(tool, mode) is False
    why(tool, {"command": "ls"}, mode=mode)


@pytest.mark.parametrize("tool, ok", [("mcp__a__b", True), ("mcp__my-server__do_it", True), ("mcp__a", False), ("mcp____b", False), ("mcp__a__", False),
                                      ("mcp__a__b c", False), ("xmcp__a__b", False)])
def test_the_tools_of_tool_servers(tool, ok):
    assert [ipc.hc_prompt_asks(tool, m) for m in ("default", "acceptEdits", "plan", "auto")] == [ok, ok, False, False]


# --- what is refused, and what a text becomes ----------------------------------------------------------------------------------
@pytest.mark.parametrize("ti", [None, [], "ls", {}, {"command": None}, {"command": ["ls"]}, {"command": " \n"}, {"command": "a\ud800"},
                                {"command": "ls", "timeout": float("nan")}])
def test_an_input_that_isnt_one(ti):
    with pytest.raises(ipc.HcRefused) as e:
        ipc.hc_prompt_item("Bash", ti, mode="default", cwd=CWD, home=HOME, **V["place"])
    assert e.value.step == "input"


@pytest.mark.parametrize("kw", [{"cell": "x" * 257}, {"where": None}, {"host": 1}, {"asked_at": "1"}, {"asked_at": True}, {"asked_at": 1.5}, {"asked_at": -1}])
def test_a_place_or_time_that_no_page_takes(kw):
    assert why(**kw) == "place"


@pytest.mark.parametrize("cwd", [" ", "/a\u200bb", "/a\rb", None])
def test_a_folder_the_person_wouldnt_see_as_it_is(cwd):
    assert why(cwd=cwd) == "bad_text"


def test_the_agents_words_come_whole_or_not_at_all():
    note = lambda d: item(tool_input={"command": "ls", "description": d})["note"]  # noqa: E731
    assert (note("n" * 1000), note("n" * 1001), note("a\u200bb"), note(7)) == ("n" * 1000, "", "", "")
    assert item("Write", {"file_path": "/a/b", "content": "", "description": "x"})["note"] == ""


@pytest.mark.parametrize("ti", [{"command": "rm -rf ~; echo " + "x" * 70_000}, {"command": "\u00fc" * 40_000}])
def test_a_text_that_doesnt_fit_is_never_cut(ti):
    it = item(tool_input=ti)
    assert (it["exact"], it["exact_bytes"], it["grants"], it["only_no"]) == ("", len(ti["command"].encode()), [], "too_long")


def test_the_same_input_makes_the_same_item_and_leaves_the_input_alone():
    ti = {"command": "ls", "timeout": 5}
    a, b = item(tool_input=ti), item(tool_input=ti)
    a["grants"].append(1)
    assert b["grants"] == [{"effect": "once"}] == [ipc.HC_GRANT_ONCE] and ti == {"command": "ls", "timeout": 5}


# --- removals of a home or a root folder -----------------------------------------------------------------------------------------
CRITICAL = [
    "rm -rf ~", "rm -rf ~/", "rm -rf ~/*", "rm -rf ~/.*", "rm -rf $HOME", 'rm -rf "$HOME"', "rm -rf ${HOME}/", "rm -rf /", "rm -rf /*", "rm -rf /etc",
    "rm -rf /home", "rm -rf /home/ck", "rm -rf /home/other", "rm -rf ..", "rm -rf ../../ck", "rm -rf /mnt/c", "rm -rf /mnt/c/Users/ck", "rm -rf //home//ck",
    "sudo rm -rf ~", "sudo -u x rm -rf /usr", "/bin/rm -rf ~", "ls && rm -rf ~", "ls; rm -rf ~", "ls\nrm -rf ~", "(rm -rf ~)", "if true; then rm -rf ~; fi",
    "cd ~ && rm -rf *", "cd && rm -rf .", "cd .. && rm -rf *", "cd / ; rm -rf usr", "cd $X && rm -rf build", "bash -c 'rm -rf ~'", 'eval "rm -rf ~"',
    "echo $(rm -rf ~)", "find ~ -delete", "find / -name x -exec rm {} ;", "find ~ -type f | xargs rm", "rm -rf $X", "rm -rf $X/build", "rm -rf ~other",
    "rm -rf ~ > /dev/null 2>&1", "rm -r\\\nf ~", "rm -rf '~", "rmdir ~", "rm -rf build ~", "timeout 5 rm -rf ~", "shred -u ~/*"]
HARMLESS = [
    "ls", "rm a.txt", "rm -rf build", "rm -rf ./build/*", "rm -rf ~/shop/build", "rm -rf /home/ck/shop/build", "rm -rf ~/old-*", "rm -rf /tmp/x/y",
    "cd api && rm -rf dist", "find . -name '*.pyc' -delete", "echo remove ~", "ls ~", "git rm a.txt", "npm run rm-old", "rm -f a.txt 2>/dev/null",
    "rm -rf node_modules && ls /"]


@pytest.mark.parametrize("cmd", CRITICAL)
def test_a_removal_of_a_home_or_root_folder_has_only_a_no(cmd):
    it = item(tool_input={"command": cmd})
    assert (it["exact"], it["grants"], it["only_no"]) == (cmd, [], "critical")
    assert item(tool_input={"command": cmd, "timeout": 5})["only_no"] == "critical"


@pytest.mark.parametrize("cmd", HARMLESS)
def test_other_commands_have_a_yes(cmd):
    assert item(tool_input={"command": cmd})["only_no"] == ""


def test_a_link_to_the_home_folder_counts_as_the_home_folder(tmp_path):
    home = tmp_path / "homes" / "ck"
    (home / "shop").mkdir(parents=True)
    (home / "shop" / "link").symlink_to(home)
    assert item(tool_input={"command": "rm -rf link/"}, cwd=str(home / "shop"), home=str(home))["only_no"] == "critical"


# --- whether a line starts something it doesn't show ------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd", ["./x.sh", "bash x.sh", ". ./x.sh", "source x", "python3 a.py", "python3.12 -c 1", "make", "npm test", "git push", "ls && ./x", "A=1 ./x", "sudo ./x",
                                 "eval x", "$(cat x)", "ls `cat x`", "no-such-program-here", "ls 'open", "env -i ls", "timeout 5 ls", "for f in a; do ./$f; done", "command ./x"])
def test_lines_that_run_a_file(cmd):
    assert ipc.hc_runs_file(cmd) is True


@pytest.mark.parametrize("cmd", ["ls", "ls -la | sort", "cd a && ls", "echo hi > a.txt", "/bin/ls", "A=1 ls", "for f in a b; do ls $f; done", "{ ls; }", "command ls"])
def test_lines_that_dont(cmd):
    assert ipc.hc_runs_file(cmd) is False


# --- which passkey ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("rule, rev, want", [("any", 0, "strong"), ("any", None, "strong"), ("any", True, "strong"), ("any", "1", "strong"), ("any", 1, "any"),
                                             ("strong", 0, "strong"), ("strong", 3, "strong"), ("unknown", 0, "unknown"), ("unknown", 5, "unknown")])
def test_a_rule_nobody_chose_is_the_strict_one(rule, rev, want):
    assert ipc.hc_prompt_rule(rule, rev) == want
