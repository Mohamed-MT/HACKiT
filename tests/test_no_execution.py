"""
HACKiT's core promise: it never executes anything. These tests make that
promise something CI enforces, not just something the README says.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parent.parent / "hackit"

FORBIDDEN_IMPORTS = {
    "subprocess", "pty", "pexpect", "commands", "multiprocessing", "ctypes", "winreg",
    "pickle", "cPickle", "dill", "marshal", "shelve", "yaml",   # unsafe deserialization
    "importlib",                                                 # config/data-driven dynamic imports
    "random",                                                    # not cryptographically secure: use `secrets` if randomness is ever needed
}
FORBIDDEN_CALLS = {
    "os.system", "os.popen", "os.execv", "os.execve", "os.execl", "os.execlp", "os.execvp", "os.execvpe",
    "os.spawnl", "os.spawnv", "os.fork", "os.posix_spawn", "eval", "exec", "compile", "__import__",
}
FORBIDDEN_NAMES = {"QProcess", "QProcessEnvironment", "QDesktopServices"}


def _py_files():
    return sorted(p for p in PKG.rglob("*.py"))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Name):
        return node.id
    return ""


@pytest.mark.parametrize("path", _py_files(), ids=lambda p: str(p.relative_to(PKG)))
def test_module_cannot_execute_anything(path):
    tree = ast.parse(path.read_text())
    problems: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            problems += [f"imports {a.name}" for a in node.names if a.name.split(".")[0] in FORBIDDEN_IMPORTS]
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in FORBIDDEN_IMPORTS:
            problems.append(f"imports from {node.module}")
        elif isinstance(node, ast.Call) and _dotted(node.func) in FORBIDDEN_CALLS:
            problems.append(f"calls {_dotted(node.func)}")
        elif isinstance(node, (ast.Name, ast.Attribute)) and _dotted(node).split(".")[-1] in FORBIDDEN_NAMES:
            problems.append(f"uses {_dotted(node)}")
    assert not problems, f"{path.name}: {problems}"


def test_executor_module_is_gone():
    assert not (PKG / "executor.py").exists()


def test_no_run_command_in_cli():
    import hackit.cli as cli

    assert not hasattr(cli, "run_command")
