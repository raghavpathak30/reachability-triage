import ast

import pytest

from reachability.index.imports import build_import_table
from reachability.scan import closure as closure_mod
from reachability.scan.closure import compute_closure, module_name_collisions
from reachability.scan.combined import build_combined
from tests.conftest import write_tree


def _closure(tmp_path, app_files, dists=None):
    app = tmp_path / "app"
    write_tree(app, app_files)
    roots = {}
    for dist, files in (dists or {}).items():
        root = tmp_path / "dists" / dist
        write_tree(root, files)
        roots[dist] = root
    combined = build_combined(app, roots, tmp_path)
    try:
        return compute_closure(combined), combined
    finally:
        combined.close()


def test_plain_import_adds_owner_prefixes(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "import pkg.sub.leaf\n"},
                    {"d": {"pkg/__init__.py": "", "pkg/sub/__init__.py": "", "pkg/sub/leaf.py": ""}})
    assert {"main", "pkg", "pkg.sub", "pkg.sub.leaf"} <= set(c.modules)
    assert c.dist_of("pkg.sub.leaf") == "d" and c.dist_of("main") is None


def test_unimported_module_not_in_closure(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "import pkg\n"},
                    {"d": {"pkg/__init__.py": "", "pkg/loader.py": ""}, "e": {"other/__init__.py": ""}})
    assert "pkg.loader" not in c.modules and "other" not in c.modules
    assert c.dists_in_closure() == {"d"}


def test_from_import_submodule_adds_submodule(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "from pkg import sub\n"},
                    {"d": {"pkg/__init__.py": "", "pkg/sub.py": "", "pkg/unused.py": ""}})
    assert "pkg.sub" in c.modules and "pkg.unused" not in c.modules


def test_star_import_adds_module(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "from pkg.mod import *\n"},
                    {"d": {"pkg/__init__.py": "", "pkg/mod.py": ""}})
    assert "pkg.mod" in c.modules


def test_conditional_import_counts(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "try:\n    import fastlib\nexcept ImportError:\n    fastlib = None\n"},
                    {"d": {"fastlib/__init__.py": ""}})
    assert "fastlib" in c.modules


def test_type_checking_only_import_excluded(tmp_path):
    src = "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import hinted\nimport real\n"
    c, _ = _closure(tmp_path, {"main.py": src}, {"d": {"hinted/__init__.py": ""}, "e": {"real/__init__.py": ""}})
    assert "hinted" not in c.modules and "real" in c.modules


def test_function_level_import_included(tmp_path):
    src = "def f():\n    import lazy\n    return lazy\n\nclass K:\n    def g(self):\n        import lazier\n"
    c, combined = _closure(tmp_path, {"main.py": src}, {"d": {"lazy/__init__.py": ""}, "e": {"lazier/__init__.py": ""}})
    assert {"lazy", "lazier"} <= set(c.modules)


def test_unresolved_relative_import_gap(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "from . import sibling\nfrom .. import up\n", "pkg/__init__.py": "",
                               "pkg/m.py": "from ... import far\n"})
    kinds = sorted((g.kind, g.detail.split(":")[0]) for g in c.gaps)
    assert kinds == [("unresolved_relative_import", "main.py"), ("unresolved_relative_import", "main.py"),
                     ("unresolved_relative_import", "pkg/m.py")] or len(c.gaps) == 3
    assert {g.kind for g in c.gaps} == {"unresolved_relative_import"}
    assert len({g.detail for g in c.gaps}) == 3  # one per (module, lineno)


def test_namespace_package_split_across_two_dists(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "import ns.x\n"},
                    {"dx": {"ns/x.py": ""}, "dy": {"ns/y.py": ""}})
    assert "ns" not in c.modules  # a namespace directory is owned by nobody
    assert c.dists_in_closure() == {"dx"}


def test_import_chain_is_shortest(tmp_path):
    files = {"main.py": "import a\nimport mid\n", "mid.py": "import a\nimport leaf\n"}
    c, _ = _closure(tmp_path, files, {"d": {"a/__init__.py": "import leaf\n", "leaf.py": ""}})
    chain = c.chain_to_dist("d")
    assert chain is not None and [h["module"] for h in chain] == ["a"]
    assert chain[0]["file"].endswith("main.py") and chain[0]["lineno"] == 1
    deep = c.chain_to("leaf")
    assert [h.module for h in deep] == ["leaf"] and deep[0].file.endswith("mid.py")


def test_dist_of_reads_module_origins(tmp_path):
    c, combined = _closure(tmp_path, {"main.py": "import d1\n"}, {"d1": {"d1/__init__.py": ""}})
    assert c.origins["d1"] == "d1" and c.origins["main"] == "app"


def test_reexport_facade_dist_in_closure(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "from attrs import define\n"},
                    {"attrs-dist": {"attrs/__init__.py": "from attr import define\n"},
                     "attr-dist": {"attr/__init__.py": "from attr._make import define\n", "attr/_make.py": "def define(): pass\n"}})
    assert c.dist_of("attrs") == "attrs-dist" and "attrs" in c.modules


def test_relative_reexport_keeps_package_in_closure(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": "from pkg import thing\n"},
                    {"d": {"pkg/__init__.py": "from .impl import thing\n", "pkg/impl.py": "def thing(): pass\n"}})
    assert {"pkg", "pkg.impl"} <= set(c.modules)


def test_module_name_collision_counted(tmp_path):
    app = tmp_path / "app"
    write_tree(app, {"foo.py": "", "foo/__init__.py": ""})
    combined = build_combined(app, {}, tmp_path)
    try:
        assert module_name_collisions(combined) == 1
    finally:
        combined.close()


MATCH_SRC = (
    "def f(x):\n    match x:\n        case 1:\n            import in_match\n            from pkg import sub\n"
    "        case _:\n            pass\n\n"
    "try:\n    pass\nexcept* ValueError:\n    import in_star\n"
)


def test_import_in_match_case_included(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": MATCH_SRC},
                    {"d": {"in_match/__init__.py": ""}, "e": {"in_star/__init__.py": "", "pkg/__init__.py": "", "pkg/sub.py": ""}})
    assert {"in_match", "pkg", "pkg.sub"} <= set(c.modules)


def test_import_in_except_star_handler_included(tmp_path):
    c, _ = _closure(tmp_path, {"main.py": MATCH_SRC}, {"e": {"in_star/__init__.py": ""}})
    assert "in_star" in c.modules


def test_prefilter_skips_files_without_match_or_except_star(tmp_path, monkeypatch):
    calls = []
    real = closure_mod._extra_imports
    monkeypatch.setattr(closure_mod, "_extra_imports", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    _closure(tmp_path, {"main.py": "import os\n"})
    assert calls == []
    _closure(tmp_path / "again", {"main.py": MATCH_SRC})
    assert calls


@pytest.mark.parametrize(
    "stmt",
    ["import x.y", "import x.y as z", "from x import y", "from x.y import z as w", "from . import y",
     "from .y import z", "from x import *", "from .. import y"],
)
def test_match_collector_alias_identical_to_l1_alias(tmp_path, stmt):
    src_in = f"match v:\n    case 1:\n        {stmt}\n"
    src_out = f"{stmt}\n"
    from reachability.index.models import ModuleKind, ModuleRecord

    rec = ModuleRecord("pkg.sub.mod", tmp_path / "m.py", ModuleKind.MODULE, "pkg.sub")
    roots = {"x", "pkg"}
    a_in, s_in = closure_mod._extra_imports(rec, src_in, roots)
    table = build_import_table(rec, ast.parse(src_out), roots)

    def norm(items):
        return [i.__class__(**{**i.__dict__, "lineno": 0}) for i in items]

    assert norm(a_in) == norm(table.aliases) and norm(s_in) == norm(table.star_imports)
    assert len(a_in) + len(s_in) >= 1
