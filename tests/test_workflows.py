"""What starts which workflow (.github/workflows). A push to main only checks. Publishing starts with one tag of one part, and a
tag of one part never starts the workflow of another: a version on PyPI or in a marketplace can't be taken back."""
import pathlib
import re

import pytest

yaml = pytest.importorskip("yaml")
FOLDER = pathlib.Path(__file__).resolve().parents[1] / ".github" / "workflows"
FLOWS = {p.name: yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(FOLDER.glob("*.yml"))}
#: every workflow and one tag that starts it (None: no tag does)
TAGS = {"ci.yml": None, "packages.yml": None, "cli-release-manifests.yml": "v1.1.0", "release-sdk.yml": "sdk-v0.12.0",
        "release-mcp.yml": "mcp-v0.1.0", "vscode-publish.yml": "vscode-v0.9.7"}
PUBLISH = {"release-sdk.yml": "pypi", "release-mcp.yml": "pypi", "vscode-publish.yml": "marketplace"}


def _on(name):
    return FLOWS[name].get("on") or FLOWS[name][True]      # YAML 1.1 reads the word `on` as true


def _fits(glob: str, tag: str) -> bool:
    """GitHub's pattern for a tag, as far as we use it: * is anything but a slash, [0-9] one of these characters."""
    return re.fullmatch("".join("[^/]*" if t == "*" else t if t[0] == "[" else re.escape(t)
                                for t in re.findall(r"\[[^]]*\]|.", glob)), tag) is not None


def test_every_workflow_is_in_this_list():
    assert set(FLOWS) == set(TAGS)


@pytest.mark.parametrize("tag", [t for t in TAGS.values() if t] + ["desktop-v0.1.8-beta"])
def test_a_tag_starts_only_its_own_workflow(tag):
    started = {n for n in FLOWS if any(_fits(g, tag) for g in (_on(n).get("push") or {}).get("tags", []))}
    assert started == {n for n, t in TAGS.items() if t == tag}


def test_a_push_to_main_starts_only_the_checks():
    by_branch = {n for n in FLOWS if "push" in _on(n) and ("branches" in _on(n)["push"] or "tags" not in _on(n)["push"])}
    assert by_branch == {"ci.yml", "packages.yml"}
    assert all(set(_on(n)) <= {"push", "pull_request", "workflow_dispatch"} for n in FLOWS)
    assert not [n for n in PUBLISH if "pull_request" in _on(n)]
    # by hand, the extension's workflow only looks unless somebody chooses "publish"; the PyPI ones can't be started by hand
    assert _on("vscode-publish.yml")["workflow_dispatch"]["inputs"]["mode"]["default"] == "verify"
    assert not [n for n in ("release-sdk.yml", "release-mcp.yml") if "workflow_dispatch" in _on(n)]


def test_every_push_to_main_keeps_its_own_check():
    """In a group they share, GitHub drops the run that waits when the next push comes."""
    for name in ("ci.yml", "packages.yml"):
        group = FLOWS[name]["concurrency"]
        assert "github.event_name == 'pull_request' && github.ref || github.run_id" in group["group"], name
        assert group["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}", name


def test_only_jobs_in_a_protected_environment_get_an_identity():
    for name, flow in FLOWS.items():
        assert flow["permissions"] == {"contents": "read"}, name
        for job, j in flow["jobs"].items():
            rights = j.get("permissions", {})
            assert set(rights.items()) <= {("contents", "read"), ("id-token", "write")}, (name, job)
            assert ("id-token" in rights) == ("environment" in j), (name, job)
            assert j.get("environment") in (None, PUBLISH.get(name)), (name, job)


def test_no_secrets_and_every_action_pinned():
    for p in FOLDER.glob("*.yml"):
        text = "\n".join(ln for ln in p.read_text(encoding="utf-8").split("\n") if not ln.lstrip().startswith("#"))
        assert not re.search(r"\bsecrets\s*[.\[]|pull_request_target|persist-credentials: true", text), p.name
        for use in re.findall(r"uses:\s*(.+)", text):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", use), (p.name, use)
