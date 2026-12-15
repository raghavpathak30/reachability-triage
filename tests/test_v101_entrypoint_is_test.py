from pathlib import Path

from reachability.index.build import build_l1_index
from reachability.index.entrypoint_models import EntrypointSource
from reachability.index.entrypoints import build_entrypoint_index
from reachability.index.symbols import build_symbol_index

from conftest import write_tree


def _build(tmp_path, files):
    write_tree(tmp_path, files)
    report = build_l1_index(tmp_path)
    symbol_index = build_symbol_index(report)
    return build_entrypoint_index(report, symbol_index, tmp_path)


def test_mock_patch_in_test_file_is_test(tmp_path):
    eps = _build(
        tmp_path,
        {
            "tests/test_x.py": (
                "import mock\n\n\n"
                "@mock.patch('x.y')\n"
                "def test_it(m):\n"
                "    pass\n"
            )
        },
    )
    assert eps
    assert all(e.is_test for e in eps)


def test_relative_root_matches_discovery(tmp_path):
    from reachability.index.discovery import module_name

    for layout in ("plain", "src"):
        root = tmp_path / layout
        base = "src/" if layout == "src" else ""
        write_tree(root, {f"{base}pkg/__init__.py": "", f"{base}pkg/a.b.py": "x = 1\n", f"{base}pkg/m.py": ""})
        report = build_l1_index(root)
        top = root / "src" if layout == "src" else root
        for m in report.modules:
            assert module_name(m.file_path.relative_to(top)) == (m.dotted_name, m.kind)


def test_fastapi_app_in_test_file_is_test(tmp_path):
    eps = _build(
        tmp_path,
        {
            "tests/test_api.py": (
                "from fastapi import FastAPI\napp = FastAPI()\n\n\n"
                "@app.get('/a')\ndef a():\n    return 1\n\n\n"
                "@app.patch('/b')\ndef b():\n    return 2\n"
            )
        },
    )
    routes = [e for e in eps if e.source == EntrypointSource.ROUTE_DECORATOR]
    assert len(routes) == 2
    assert all(e.is_test for e in routes)


def test_celery_task_in_test_file_is_test(tmp_path):
    eps = _build(
        tmp_path,
        {"tests/test_tasks.py": "from celery import shared_task\n\n\n@shared_task\ndef t():\n    return 1\n"},
    )
    ep = next(e for e in eps if e.source == EntrypointSource.CELERY_TASK)
    assert ep.is_test is True


def test_dunder_main_in_test_file_is_test(tmp_path):
    eps = _build(tmp_path, {"tests/helper.py": "def f():\n    return 1\n\n\nif __name__ == '__main__':\n    f()\n"})
    ep = next(e for e in eps if e.source == EntrypointSource.DUNDER_MAIN)
    assert ep.is_test is True


def test_console_script_target_in_test_file_is_test(tmp_path):
    eps = _build(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "x"\n\n[project.scripts]\nxcli = "tests.tool:run"\n',
            "tests/__init__.py": "",
            "tests/tool.py": "def run():\n    return 1\n",
        },
    )
    ep = next(e for e in eps if e.source == EntrypointSource.CONSOLE_SCRIPT)
    assert ep.is_test is True


def test_app_under_parent_folder_named_tests_is_not_test(tmp_path):
    repo = tmp_path / "tests" / "myapp"
    eps = _build(
        repo,
        {
            "mod.py": "@app.get('/x')\ndef h():\n    return 1\n\n\nif __name__ == '__main__':\n    h()\n",
            "tests/test_x.py": "@app.get('/y')\ndef test_y():\n    return 1\n",
        },
    )
    in_mod = [e for e in eps if e.module == "mod"]
    assert in_mod and all(not e.is_test for e in in_mod)
    in_test = [e for e in eps if e.module == "tests.test_x"]
    assert in_test and all(e.is_test for e in in_test)


def test_src_layout_relative_to_src(tmp_path):
    eps = _build(
        tmp_path,
        {
            "src/pkg/__init__.py": "",
            "src/pkg/mod.py": "@app.get('/x')\ndef h():\n    return 1\n",
            "src/tests/test_x.py": "@app.get('/y')\ndef test_y():\n    return 1\n",
        },
    )
    assert all(not e.is_test for e in eps if e.module == "pkg.mod")
    assert all(e.is_test for e in eps if e.module == "tests.test_x")


def test_every_entry_in_test_file_is_test(tmp_path):
    from reachability.index.entrypoints import is_test_relpath

    files = {
        "tests/test_a.py": "@app.get('/a')\ndef test_a():\n    pass\n\n\nif __name__ == '__main__':\n    test_a()\n",
        "pkg/__init__.py": "",
        "pkg/b_test.py": "@app.post('/b')\ndef b():\n    pass\n",
        "pkg/real.py": "@app.get('/r')\ndef r():\n    pass\n",
    }
    eps = _build(tmp_path, files)
    for e in eps:
        assert e.is_test == is_test_relpath(Path(e.file).relative_to(tmp_path))
    assert any(not e.is_test for e in eps)
