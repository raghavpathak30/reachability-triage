import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_pyproject_metadata():
    p = _pyproject()
    proj = p["project"]
    assert proj["name"] == "reachability-triage"
    assert proj["version"] == "0.7.0.dev0"
    assert proj["requires-python"] == ">=3.11"
    assert proj["scripts"] == {"reachability": "reachability.cli:main"}
    assert "hatchling>=1.27,<2" in p["build-system"]["requires"]
    assert "packaging>=26.3,<27" in proj["dependencies"]


def test_no_pytest_section_and_pytest_ini_present():
    assert "pytest" not in _pyproject().get("tool", {})
    assert (ROOT / "pytest.ini").is_file()


def test_main_importable_at_declared_path():
    from reachability.cli import main

    assert callable(main)


import ast
import re
import sys

SRC = ROOT / "src"


def _module_file(dotted: str) -> Path | None:
    base = SRC.joinpath(*dotted.split("."))
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py")
    return None


def _with_parent_packages(path: Path) -> set[Path]:
    out = {path}
    cur = path.parent
    while cur != SRC:
        if (cur / "__init__.py").is_file():
            out.add(cur / "__init__.py")
        cur = cur.parent
    return out


def _import_closure() -> tuple[set[Path], set[str]]:
    """First-party files and third-party top-level names reachable from reachability.cli by import statements."""
    files: set[Path] = set()
    parsed: set[Path] = set()
    third: set[str] = set()
    todo = [SRC / "reachability" / "cli.py"]
    while todo:
        path = todo.pop()
        if path in parsed:
            continue
        parsed.add(path)
        files |= _with_parent_packages(path)
        todo += [p for p in _with_parent_packages(path) if p not in parsed]
        package = ".".join(path.relative_to(SRC).with_suffix("").parts)
        if path.name != "__init__.py":
            package = package.rsplit(".", 1)[0]
        else:
            package = package.removesuffix(".__init__")
        names: list[str] = []
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    parts = package.split(".")
                    base = ".".join(parts[: len(parts) - node.level + 1])
                    root = f"{base}.{node.module}" if node.module else base
                else:
                    root = node.module or ""
                names.append(root)
                names += [f"{root}.{a.name}" for a in node.names]
        for name in names:
            top = name.split(".")[0]
            if top == "reachability":
                target = _module_file(name)
                if target is not None:
                    todo.append(target)
            elif top not in sys.stdlib_module_names:
                third.add(top)
    return {f for f in files}, third


def _declared_dependencies() -> set[str]:
    deps = _pyproject()["project"]["dependencies"]
    return {re.split(r"[<>=!~;\[ ]", d, maxsplit=1)[0].lower().replace("_", "-") for d in deps}


def test_runtime_dependencies_match_import_closure():
    _, third = _import_closure()
    assert {t.lower().replace("_", "-") for t in third} == _declared_dependencies() == {"packaging"}


def _included_files() -> set[Path]:
    include = _pyproject()["tool"]["hatch"]["build"]["targets"]["wheel"]["include"]
    files: set[Path] = set()
    for entry in include:
        p = ROOT / entry
        if p.is_dir():
            files |= {f for f in p.rglob("*.py")}
        else:
            assert p.is_file(), f"hatch include names a missing file: {entry}"
            files.add(p)
    return files


def test_wheel_include_list_equals_closure_files():
    files, _ = _import_closure()
    assert _included_files() == files


def test_wheel_excludes_service_code():
    shipped = {str(f.relative_to(SRC)) for f in _included_files()}
    for banned in ("reachability/db", "reachability/agent", "reachability/triage/job_runner.py",
                   "reachability/triage/worker.py", "reachability/triage/groq_llm.py"):
        assert not any(s.startswith(banned) for s in shipped)


def test_new_cli_modules_have_no_banned_text():
    for name in ("osvdb.py", "cachedir.py", "snapshot_select.py", "cachelock.py", "cacheclear.py"):
        text = (SRC / "reachability" / name).read_text()
        for banned in ("import socket", "import subprocess", "import requests", "importlib", "print(",
                       "packaging._parser"):
            assert banned not in text, (name, banned)
        assert "not_reachable" not in text
