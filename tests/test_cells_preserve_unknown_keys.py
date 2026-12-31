"""Unit tests ensuring cli/amdx.py preserves unknown top-level and per-cell keys in cells.json.

Stdlib unittest only (runs with `python -m unittest tests/test_cells_preserve_unknown_keys.py`).
All data lives in isolated temporary directories with synthetic values; real host state is never touched.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
AMDX_PATH = ROOT / "cli" / "amdx.py"

MESH = "msh_" + "a" * 32
IID1 = "ins_" + "1" * 32
IID2 = "ins_" + "2" * 32
BASE = "https://example.test"
CREATED = "2026-12-01T00:00:00Z"


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_preserve_keys_test", AMDX_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


amdx = _load_amdx()


class TestCellsPreserveUnknownKeys(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        self.state_home = self.root / "state"
        self.cells_root = self.root / "config" / "cells"
        self.cells_path = self.state_home / "a4sx" / "cells.json"
        self._patches = [
            mock.patch.object(amdx, "_state_home", return_value=str(self.state_home)),
            mock.patch.object(amdx, "_mesh_cells_root", return_value=str(self.cells_root)),
            mock.patch.object(amdx, "_mesh_cells_list_path", return_value=str(self.cells_path)),
            mock.patch.object(amdx, "_ipc_secure_dir", lambda *_a, **_kw: None),
            mock.patch.object(amdx, "_ipc_private_file_ok", lambda _p: True),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _store_cell(self, name: str, iid: str, *, mesh_id: str = MESH, mesh_name: str = "review-ring",
                    needs_approval: bool = False) -> dict:
        key_dir = self.cells_root / mesh_id
        key_dir.mkdir(parents=True, exist_ok=True)
        key_path = key_dir / f"{name}.key"
        meta_path = key_dir / f"{name}.json"
        key_path.write_text("a4sx_synthetic_key_not_real\n", encoding="utf-8")
        meta = {
            "v": 1,
            "scopes": [amdx.MESH_PAIR_SCOPE],
            "token_id": "tok_synth",
            "base": BASE,
            "created": CREATED,
            "meshes": [mesh_id],
            "cells": [iid],
            "name": name,
            "instance_id": iid,
            "mesh_name": mesh_name,
            "via": "claim",
        }
        if needs_approval:
            meta["needs_approval"] = True
        meta_path.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
        return {
            "name": name,
            "instance_id": iid,
            "mesh_id": mesh_id,
            "mesh_name": mesh_name,
            "base": BASE,
            "key": amdx._mesh_cell_ref(mesh_id, name),
            "created": CREATED,
            "needs_approval": needs_approval,
        }

    def _write_cells_json(self, doc: dict) -> None:
        self.cells_path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(doc, indent=1) + "\n").encode("utf-8")
        self.cells_path.write_bytes(data)
        if os.name != "nt":
            os.chmod(self.cells_path, 0o600)

    def _read_cells_json(self) -> dict:
        return json.loads(self.cells_path.read_text(encoding="utf-8"))

    def test_round_trip_preserves_unknown_top_level_and_per_cell_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        unknown_top = {
            "auto_wake": [IID1],
            "auto_wake_off": [IID2],
            "slow_down_replies_off": [IID1],
            "wake_prompt_dismissed": False,
            "grok_top": {"enabled": False, "retries": 0, "tags": ["fast", "local"], "empty": []},
            "codex_cfg": {"nested": {"flag": True, "count": 0, "note": None}},
            "empty_str": "",
            "zero_int": 0,
            "null_val": None,
            "empty_dict": {},
        }
        unknown_cell = {
            "auto_wake": False,
            "auto_wake_off": False,
            "slow_down_replies_off": True,
            "wake_prompt_dismissed": False,
            "grok_foo": {"nested": [1, False, None, {"x": 0}], "flag": False},
            "codex_session": "sess_synth_1",
            "custom_int": 0,
            "custom_str": "",
            "custom_null": None,
            "custom_list": [],
            "custom_dict": {},
        }
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, **unknown_cell}],
            **unknown_top,
        })

        lst = amdx._mesh_cells_list_set(lambda l: l.update(default=IID1))
        for internal in ("_raw", "_broken", "_extra_top", "_extra_cells"):
            self.assertNotIn(internal, lst)

        saved = self._read_cells_json()
        self.assertEqual(saved["default"]["instance_id"], IID1)
        for k, v in unknown_top.items():
            self.assertIn(k, saved, f"missing top-level key {k}")
            self.assertEqual(saved[k], v)
            self.assertIs(type(saved[k]), type(v))

        self.assertEqual(len(saved["cells"]), 1)
        sc = saved["cells"][0]
        for k, v in unknown_cell.items():
            self.assertIn(k, sc, f"missing per-cell key {k}")
            self.assertEqual(sc[k], v)
            self.assertIs(type(sc[k]), type(v))

        for computed in amdx._MESH_CELLS_COMPUTED_FIELDS:
            self.assertNotIn(computed, sc)

    def test_updating_known_fields_keeps_unknown_keys_and_explicit_removals_work(self) -> None:
        c1 = self._store_cell("alpha", IID1, needs_approval=True)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{
                **c1,
                "grok_foo": {"enabled": False},
                "codex_label": "night-shift",
                "auto_wake": False,
            }],
            "local_login": [IID1],
            "relay_pins": {IID1: ["beta"]},
            "auto_wake": [IID1],
            "auto_wake_off": [],
            "slow_down_replies_off": [IID1],
            "wake_prompt_dismissed": False,
        })

        def upd(l: dict) -> None:
            l["default"] = IID1
            l.pop("relay_pins", None)
            for x in l["cells"]:
                if x["instance_id"] == IID1:
                    x["local_login"] = False
                    x["local_login_off"] = True
                    x["auto_allow_ipc"] = True
                    x.pop("needs_approval", None)

        amdx._mesh_cells_list_set(upd)
        saved = self._read_cells_json()

        self.assertNotIn("local_login", saved)
        self.assertEqual(saved["local_login_off"], [IID1])
        self.assertEqual(saved["auto_allow_ipc"], [IID1])
        self.assertNotIn("relay_pins", saved)
        self.assertIsNone(saved["cells"][0]["needs_approval"])

        self.assertEqual(saved["auto_wake"], [IID1])
        self.assertEqual(saved["auto_wake_off"], [])
        self.assertEqual(saved["slow_down_replies_off"], [IID1])
        self.assertIs(saved["wake_prompt_dismissed"], False)
        self.assertEqual(saved["cells"][0]["grok_foo"], {"enabled": False})
        self.assertEqual(saved["cells"][0]["codex_label"], "night-shift")
        self.assertIs(saved["cells"][0]["auto_wake"], False)

    def test_auto_rewrite_when_new_cell_appears_preserves_unknown_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, "grok_foo": {"keep": True, "count": 0}, "auto_wake": False}],
            "auto_wake": [IID1],
            "slow_down_replies_off": [IID1],
            "wake_prompt_dismissed": False,
        })
        self._store_cell("beta", IID2)

        lst = amdx._mesh_cells_list(write=True)
        for internal in ("_raw", "_broken", "_extra_top", "_extra_cells"):
            self.assertNotIn(internal, lst)
        self.assertEqual([c["instance_id"] for c in lst["cells"]], [IID1, IID2])

        saved = self._read_cells_json()
        self.assertEqual(saved["auto_wake"], [IID1])
        self.assertEqual(saved["slow_down_replies_off"], [IID1])
        self.assertIs(saved["wake_prompt_dismissed"], False)

        by_id = {c["instance_id"]: c for c in saved["cells"]}
        self.assertEqual(by_id[IID1]["grok_foo"], {"keep": True, "count": 0})
        self.assertIs(by_id[IID1]["auto_wake"], False)
        self.assertEqual(set(by_id[IID2].keys()), set(amdx.MESH_CELLS_LIST_FIELDS))

    def test_removing_one_cell_drops_its_extra_keys_and_keeps_other_cells(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        c2 = self._store_cell("beta", IID2)
        self._write_cells_json({
            "v": 1,
            "default": {"base": BASE, "mesh_id": MESH, "name": "alpha", "instance_id": IID1},
            "cells": [
                {**c1, "grok_one": True},
                {**c2, "grok_two": False, "codex_note": "stay"},
            ],
            "auto_wake_off": [IID2],
            "wake_prompt_dismissed": True,
        })

        def drop_alpha(l: dict) -> None:
            l["cells"] = [x for x in l["cells"] if x["instance_id"] != IID1]
            if l["default"] == IID1:
                l["default"] = None

        amdx._mesh_cells_list_set(drop_alpha)
        saved = self._read_cells_json()
        self.assertIsNone(saved["default"])
        self.assertEqual(len(saved["cells"]), 1)
        self.assertEqual(saved["cells"][0]["instance_id"], IID2)
        self.assertIs(saved["cells"][0]["grok_two"], False)
        self.assertEqual(saved["cells"][0]["codex_note"], "stay")
        self.assertEqual(saved["auto_wake_off"], [IID2])
        self.assertIs(saved["wake_prompt_dismissed"], True)

    def test_replacing_cell_dict_with_same_identity_preserves_unknown_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, "grok_foo": [1, False, {"a": 2}], "auto_wake": False}],
            "auto_wake": [IID1],
        })

        fresh_entry = {**c1, "mesh_name": "renamed-ring"}

        def replace(l: dict) -> None:
            l["cells"] = [x for x in l["cells"] if x["instance_id"] != IID1] + [fresh_entry]

        amdx._mesh_cells_list_set(replace)
        saved = self._read_cells_json()
        self.assertEqual(saved["auto_wake"], [IID1])
        self.assertEqual(saved["cells"][0]["mesh_name"], "renamed-ring")
        self.assertEqual(saved["cells"][0]["grok_foo"], [1, False, {"a": 2}])
        self.assertIs(saved["cells"][0]["auto_wake"], False)

    def test_no_unknown_keys_keeps_exact_existing_shape(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({"v": 1, "default": None, "cells": [c1]})

        amdx._mesh_cells_list_set(lambda l: l.update(default=IID1))
        saved = self._read_cells_json()
        self.assertEqual(set(saved.keys()), {"v", "default", "cells"})
        self.assertEqual(set(saved["cells"][0].keys()), set(amdx.MESH_CELLS_LIST_FIELDS))

    def test_direct_save_preserves_unknown_keys_and_excludes_internal_fields(self) -> None:
        self.cells_path.parent.mkdir(parents=True, exist_ok=True)
        c1 = self._store_cell("alpha", IID1)
        c1["path"] = str(self.cells_root / MESH / "alpha.key")
        c1["local_login"] = False
        c1["duplicate"] = False
        c1["codex_extra"] = {"enabled": False, "items": [0, 1]}
        lst = {
            "default": IID1,
            "cells": [c1],
            "_raw": {"should": "not-be-saved"},
            "_broken": False,
            "grok_direct": False,
        }
        amdx._mesh_cells_list_save(lst)
        saved = self._read_cells_json()
        self.assertNotIn("_raw", saved)
        self.assertNotIn("_broken", saved)
        self.assertIs(saved["grok_direct"], False)
        sc = saved["cells"][0]
        self.assertEqual(sc["codex_extra"], {"enabled": False, "items": [0, 1]})
        self.assertNotIn("path", sc)
        self.assertNotIn("local_login", sc)
        self.assertNotIn("duplicate", sc)

    def test_rename_move_key_preserves_unknown_per_cell_and_top_level_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": {"base": BASE, "mesh_id": MESH, "name": "alpha", "instance_id": IID1},
            "cells": [{
                **c1,
                "grok_foo": {"enabled": True, "nested": [0, False, "keep"]},
                "codex_label": "renamed-cell",
                "auto_wake": False,
            }],
            "auto_wake": [IID1],
            "wake_prompt_dismissed": False,
        })

        lst_before = amdx._mesh_cells_list(write=False)
        cell_entry = lst_before["cells"][0]

        def fake_store_key(path: str, key: str, meta: dict, _home: str) -> None:
            p = pathlib.Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(key + "\n", encoding="utf-8")
            p.with_suffix(".json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")

        with mock.patch.object(amdx, "_mesh_store_key", fake_store_key):
            err = amdx._mesh_cell_move_key(cell_entry, "beta")
        self.assertIsNone(err)

        saved = self._read_cells_json()
        self.assertEqual(saved["default"]["name"], "beta")
        self.assertEqual(saved["default"]["instance_id"], IID1)
        self.assertEqual(saved["auto_wake"], [IID1])
        self.assertIs(saved["wake_prompt_dismissed"], False)
        self.assertEqual(len(saved["cells"]), 1)
        sc = saved["cells"][0]
        self.assertEqual(sc["name"], "beta")
        self.assertEqual(sc["instance_id"], IID1)
        self.assertEqual(sc["grok_foo"], {"enabled": True, "nested": [0, False, "keep"]})
        self.assertEqual(sc["codex_label"], "renamed-cell")
        self.assertIs(sc["auto_wake"], False)

    def test_rename_in_update_callback_preserves_unknown_per_cell_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, "grok_foo": {"stay": True}, "codex_note": "cb-rename"}],
        })

        def rename_cb(l: dict) -> None:
            l["cells"][0]["name"] = "beta"

        amdx._mesh_cells_list_set(rename_cb)
        saved = self._read_cells_json()
        sc = saved["cells"][0]
        self.assertEqual(sc["name"], "beta")
        self.assertEqual(sc["grok_foo"], {"stay": True})
        self.assertEqual(sc["codex_note"], "cb-rename")

    def test_duplicate_key_files_do_not_leak_unknown_per_cell_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, "grok_secret": "only-alpha"}],
        })
        # Add a second key file claiming the same instance_id.
        self._store_cell("alpha-dup", IID1)

        lst = amdx._mesh_cells_list(write=True)
        self.assertTrue(all(c["duplicate"] for c in lst["cells"]))
        saved = self._read_cells_json()
        by_name = {c["name"]: c for c in saved["cells"]}
        self.assertEqual(by_name["alpha"].get("grok_secret"), "only-alpha")
        self.assertNotIn("grok_secret", by_name["alpha-dup"])

    def test_duplicate_after_rename_does_not_leak_unknown_per_cell_keys(self) -> None:
        c1 = self._store_cell("alpha", IID1)
        self._write_cells_json({
            "v": 1,
            "default": None,
            "cells": [{**c1, "grok_secret": "only-alpha"}],
        })
        # Remove old key file and place two new key files sharing IID1.
        old_key = self.cells_root / MESH / "alpha.key"
        old_key.unlink()
        old_key.with_suffix(".json").unlink()
        self._store_cell("beta", IID1)
        self._store_cell("gamma", IID1)

        lst = amdx._mesh_cells_list(write=True)
        self.assertTrue(all(c["duplicate"] for c in lst["cells"]))
        saved = self._read_cells_json()
        for sc in saved["cells"]:
            self.assertNotIn("grok_secret", sc)


if __name__ == "__main__":
    unittest.main()
