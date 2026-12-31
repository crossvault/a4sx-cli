"""Regression tests for Windows file-handle & encoding hygiene in cli/ (#159)."""

import ast
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _parse_func(rel_path: str, func_name: str) -> ast.FunctionDef:
    src = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    tree = ast.parse(src, filename=rel_path)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            return node
    raise AssertionError(f"{func_name} not found in {rel_path}")


def _with_open_calls(fn: ast.FunctionDef) -> list[ast.Call]:
    calls = []
    for node in ast.walk(fn):
        if isinstance(node, ast.With):
            for item in node.items:
                expr = item.context_expr
                if (
                    isinstance(expr, ast.Call)
                    and isinstance(expr.func, ast.Name)
                    and expr.func.id == "open"
                ):
                    calls.append(expr)
    return calls


def _bare_open_calls(fn: ast.FunctionDef) -> list[ast.Call]:
    in_with = set(_with_open_calls(fn))
    bare = []
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "open"
            and node not in in_with
        ):
            bare.append(node)
    return bare


class TestCliWinHygiene159(unittest.TestCase):
    def test_ipc_proxy_next_seq_closes_seq_file_before_replace(self):
        fn = _parse_func("cli/ipc_proxy.py", "next_seq")
        self.assertEqual(_bare_open_calls(fn), [], "next_seq must not leave open() outside a with block")
        with_opens = _with_open_calls(fn)
        self.assertTrue(with_opens, "next_seq should read seq inside a with open(...) block")
        for call in with_opens:
            self.assertTrue(
                any(kw.arg == "encoding" for kw in call.keywords),
                "next_seq open() must specify encoding=",
            )

    def test_amdx_numbered_pick_uses_with_and_utf8(self):
        fn = _parse_func("cli/amdx.py", "_numbered_pick")
        self.assertEqual(_bare_open_calls(fn), [], "_numbered_pick must close tty via with open(...)")
        with_opens = _with_open_calls(fn)
        self.assertEqual(len(with_opens), 1)
        enc_kws = [kw for kw in with_opens[0].keywords if kw.arg == "encoding"]
        self.assertEqual(len(enc_kws), 1)
        self.assertIsInstance(enc_kws[0].value, ast.Constant)
        self.assertEqual(enc_kws[0].value.value, "utf-8")

    def test_amdx_rename_notice_closes_stamp_file(self):
        fn = _parse_func("cli/amdx.py", "_rename_notice")
        self.assertEqual(_bare_open_calls(fn), [], "_rename_notice must not leave stamp open() outside with")
        with_opens = _with_open_calls(fn)
        self.assertGreaterEqual(len(with_opens), 1)
        for call in with_opens:
            self.assertTrue(
                any(kw.arg == "encoding" for kw in call.keywords),
                "_rename_notice open() must specify encoding=",
            )
        calls = {
            node.func.id
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertTrue(
            len(with_opens) >= 2 or "pf_write_private" in calls,
            "_rename_notice must write the stamp via with open(...) or pf_write_private",
        )


if __name__ == "__main__":
    unittest.main()
