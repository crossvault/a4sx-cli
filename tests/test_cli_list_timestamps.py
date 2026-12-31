"""amdx 0.9.0: `amdx list` shows when each saved session was created (first upload) and last updated
(last push) plus its version count, in the viewer's local zone, and `--sort updated|created|name`
(default updated, newest first). An older collector without the fields prints `-` and never crashes."""
import pathlib
from datetime import timedelta, timezone

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_list_ts", cache=False)

ROWS = [
    {"id": "col-lib-a", "label": "alpha", "title": "Alpha", "tags": [],
     "created_at": "2026-09-20T10:00:00+00:00", "updated_at": "2026-09-28T09:00:00+00:00", "versions": 3},
    {"id": "col-lib-b", "label": "bravo", "title": "Bravo", "tags": [],
     "created_at": "2026-09-25T10:00:00+00:00", "updated_at": "2026-09-29T21:50:00+00:00", "versions": 1},
    {"id": "col-lib-c", "label": "charlie", "title": "Charlie", "tags": [],
     "created_at": "2026-09-27T08:00:00+00:00", "updated_at": "2026-09-27T08:00:00+00:00", "versions": 1,
     "parent": {"cid": "col-lib-a", "version": "v0.0.2"}, "forked_at": "2026-09-27T08:00:00+00:00"},
    {"id": "col-lib-old", "label": "old", "title": "Old collector row", "tags": []},   # no times
]


def test_version_is_minor_bumped():
    # at least the 0.9.0 feature release (later hotfixes, e.g. 0.9.1, keep this green)
    assert tuple(int(x) for x in amdx.__version__.split(".")) >= (0, 9, 0)


def test_fmt_ts_is_compact_and_local():
    assert amdx._fmt_ts("2026-09-29T21:50:00+00:00", timezone.utc) == "2026-09-29 21:50"
    assert amdx._fmt_ts("2026-09-29T21:50:00Z", timezone(timedelta(hours=2))) == "2026-09-29 23:50"
    assert amdx._fmt_ts(None) == "-" and amdx._fmt_ts("nope") == "-"


@pytest.mark.parametrize("key,expected", [
    ("updated", ["bravo", "alpha", "charlie", "old"]),
    ("created", ["charlie", "bravo", "alpha", "old"]),
    ("name", ["alpha", "bravo", "charlie", "old"]),
])
def test_sort_rows(key, expected):
    assert [r["label"] for r in amdx._sort_rows(ROWS, key)] == expected


def _run(monkeypatch, capsys, argv):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"sessions": [dict(r) for r in ROWS]}))
    monkeypatch.setattr(amdx, "_fmt_ts", lambda iso, tz=None, _f=amdx._fmt_ts: _f(iso, timezone.utc))
    monkeypatch.setattr(amdx.sys, "argv", ["amdx", *argv])   # through the real argparse wiring
    assert amdx.main() == 0
    return capsys.readouterr().out.splitlines()


def test_list_prints_created_updated_versions(monkeypatch, capsys):
    out = _run(monkeypatch, capsys, ["list"])
    assert out[0].split() == ["#", "name", "created", "updated", "vers", "ctx", "title"]
    body = "\n".join(out[1:])
    # default = last updated first; the fork stays nested under its parent
    assert out[1].split()[1] == "bravo" and "2026-09-25 10:00" in out[1] and "2026-09-29 21:50" in out[1]
    assert out[2].split()[1] == "alpha" and "2026-09-20 10:00  2026-09-28 09:00     3" in out[2]
    assert "└─ charlie" in out[3]
    assert "Old collector row" in body and out[4].count(" - ") >= 1


def test_list_sort_name(monkeypatch, capsys):
    out = _run(monkeypatch, capsys, ["list", "--sort", "name"])
    assert [ln.split()[1] for ln in out[1:]] == ["alpha", "└─", "bravo", "old"]


def test_list_sort_created(monkeypatch, capsys):
    out = _run(monkeypatch, capsys, ["list", "--sort", "created"])
    assert [ln.split()[1] for ln in out[1:]] == ["bravo", "alpha", "└─", "old"]


def test_unknown_sort_is_rejected(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["amdx", "list", "--sort", "size"])
    with pytest.raises(SystemExit) as e:
        amdx.main()
    assert e.value.code == 2 and "invalid choice" in capsys.readouterr().err


def test_completion_offers_sort_values():
    c = amdx._bash_completion()
    # #1620 B6: --sort completes per command (search has its own sort values); list keeps these
    sort_case = c.split("    --sort)", 1)[1].split(";;", 1)[0]
    assert 'else COMPREPLY=($(compgen -W "updated created name"' in sort_case
    assert 'list)          COMPREPLY=($(compgen -W "--sort"' in amdx._bash_completion()
