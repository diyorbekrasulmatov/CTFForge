"""Offline static verification: syntax compilation, security AST checks, and basic lint."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
ALLOWED_SUBPROCESS_REL = Path("runner/executor.py")


def check_file(path: Path) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(BACKEND_ROOT)
    source = path.read_text(encoding="utf-8")

    try:
        tree = ast.parse(source, filename=str(rel))
    except SyntaxError as exc:
        return [f"{rel}:{exc.lineno}: SyntaxError: {exc.msg}"]

    if rel == Path("scripts/lint_and_typecheck.py"):
        return errors

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess" and rel != ALLOWED_SUBPROCESS_REL:
                    errors.append(
                        f"{rel}:{node.lineno}: Forbidden 'import subprocess' outside runner/executor.py"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module == "subprocess" and rel != ALLOWED_SUBPROCESS_REL:
                errors.append(
                    f"{rel}:{node.lineno}: Forbidden 'from subprocess import ...' outside runner/executor.py"
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                errors.append(f"{rel}:{node.lineno}: Forbidden dynamic call '{node.func.id}()'")
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
                and node.func.attr in ("system", "popen")
            ):
                errors.append(f"{rel}:{node.lineno}: Forbidden 'os.{node.func.attr}()'")
        elif isinstance(node, ast.keyword) and node.arg == "shell":
            if isinstance(node.value, ast.Constant) and node.value.value is True:
                errors.append(f"{rel}:{node.lineno}: Forbidden 'shell=True'")

    return errors


def main() -> int:
    py_files = [
        p
        for p in sorted(BACKEND_ROOT.rglob("*.py"))
        if ".venv" not in p.parts and "__pycache__" not in p.parts
    ]
    all_errors: list[str] = []
    for py_file in py_files:
        all_errors.extend(check_file(py_file))

    if all_errors:
        for err in all_errors:
            print(err, file=sys.stderr)
        return 1

    print(f"Static lint & security AST check passed across {len(py_files)} Python files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
