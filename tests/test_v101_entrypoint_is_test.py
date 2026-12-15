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
