"""Static hygiene checks that need no third-party packages.

They guard two things that crept in before: imports nobody uses, and Optional
values passed where a plain str or int is required (checked with mypy when it
is installed, skipped otherwise).
"""
import ast
import importlib.util
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def unused_imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    lines = path.read_text(encoding="utf-8").splitlines()
    imported = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name).split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
            for a in node.names:
                imported[a.asname or a.name] = node.lineno
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    # names in string annotations (from __future__ import annotations keeps them as AST, but be safe)
    used |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return sorted(name for name, line in imported.items()
                  if name not in used and "noqa" not in lines[line - 1])


class HygieneTests(unittest.TestCase):
    def test_no_unused_imports(self):
        files = [p for p in list((ROOT / "passive_audit").glob("*.py")) + list((ROOT / "tests").glob("*.py"))
                 if p.name != "__init__.py"]
        problems = {p.relative_to(ROOT).as_posix(): u for p in files if (u := unused_imports(p))}
        self.assertEqual(problems, {})

    @unittest.skipUnless(importlib.util.find_spec("mypy"), "mypy is not installed")
    def test_package_type_checks(self):
        done = subprocess.run([sys.executable, "-m", "mypy", "passive_audit", "--ignore-missing-imports"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
