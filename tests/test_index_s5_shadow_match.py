"""S5 (DECISIONS §42 items 2 and 3): duplicate module names; defs and imports in `match` and `except*`."""

import pytest

from reachability.index.build import build_l1_index
from reachability.index.edges_models import Confidence
from reachability.index.reachability import compute_reachability
from reachability.index.reachability_models import Verdict
from reachability.triage.index_adapter import build_repo_index
from tests.conftest import write_tree

CALLS = "def f():\n    print()\n"


def _names(report):
    return sorted(m.dotted_name for m in report.modules)


def test_package_wins_over_same_named_module(tmp_path):
    # lightrag-hku 1.3.9 ships lightrag/llm.py beside lightrag/llm/__init__.py
    write_tree(tmp_path, {
        "lightrag/__init__.py": "",
        "lightrag/llm.py": "import os\n\n\n" + CALLS,
        "lightrag/llm/__init__.py": "def g():\n    print()\n",
        "lightrag/llm/openai.py": CALLS,
    })
    idx = build_repo_index(tmp_path)
    assert _names(idx.report) == ["lightrag", "lightrag.llm", "lightrag.llm.openai"]
    assert "g" in {n.qualname for n in idx.symbol_index["lightrag.llm"].nodes}
    [s] = idx.report.shadowed
    assert s.dotted_name == "lightrag.llm"
    assert s.file_path == tmp_path / "lightrag/llm.py" and s.kept == tmp_path / "lightrag/llm/__init__.py"


def test_dotted_file_name_loses_to_the_importable_module(tmp_path):
    write_tree(tmp_path, {"a/b.py": CALLS, "a.b.py": "x = 1\n\n\n" + CALLS})
    idx = build_repo_index(tmp_path)
    assert _names(idx.report) == ["a.b"]
    assert idx.report.modules[0].file_path == tmp_path / "a/b.py"
    assert [s.file_path.name for s in idx.report.shadowed] == ["a.b.py"]


def test_dotted_package_directory_loses_to_a_plain_module(tmp_path):
    write_tree(tmp_path, {"a/b.py": CALLS, "a.b/__init__.py": "x = 1\n\n\n" + CALLS})
    assert build_l1_index(tmp_path).modules[0].file_path == tmp_path / "a/b.py"


def test_no_duplicates_means_nothing_shadowed(tmp_path):
    write_tree(tmp_path, {"a/__init__.py": "", "a/b.py": CALLS})
    assert build_l1_index(tmp_path).shadowed == []


NESTED = {
    "match": "match v:\n    case 1:\n        {}\n    case _:\n        pass\n",
    "except_star": "try:\n    pass\nexcept* ValueError:\n    {}\n",
    "match_in_function": "def outer(v):\n    match v:\n        case 1:\n            {}\n",
    "match_guarded_in_with": "with open('x') as fh:\n    match fh:\n        case 1 if fh:\n            {}\n",
}


@pytest.mark.parametrize("shape", NESTED)
def test_def_with_a_call_is_indexed_in_match_and_except_star(tmp_path, shape):
    indent = {"match": 8, "except_star": 4, "match_in_function": 12, "match_guarded_in_with": 12}[shape]
    body = f"def c():\n{' ' * (indent + 4)}print()"
    write_tree(tmp_path, {"m.py": NESTED[shape].format(body)})
    idx = build_repo_index(tmp_path)
    qual = "outer.c" if shape == "match_in_function" else "c"
    assert qual in {n.qualname for n in idx.symbol_index["m"].nodes}
    assert any(e.caller_id == f"m:{qual}" and e.callee_id == "ext:builtins.print" for e in idx.edges)


def test_class_in_match_case_gets_its_methods(tmp_path):
    write_tree(tmp_path, {"m.py": "match v:\n    case 1:\n        class C:\n            def a(self):\n                self.b()\n            def b(self):\n                pass\n"})
    idx = build_repo_index(tmp_path)
    assert any(e.caller_id == "m:C.a" and e.callee_id == "m:C.b" for e in idx.edges)


@pytest.mark.parametrize("shape", ["match", "except_star"])
def test_import_in_match_and_except_star_is_in_the_import_table(tmp_path, shape):
    write_tree(tmp_path, {"m.py": NESTED[shape].format("from lib import f"), "lib.py": CALLS})
    [a] = build_l1_index(tmp_path).import_tables["m"].aliases
    assert (a.resolved_absolute, a.target_symbol, a.conditional) == ("lib", "f", False)


def test_call_through_an_import_in_a_match_case_is_reachable(tmp_path):
    write_tree(tmp_path, {
        "m.py": "def main(v):\n    match v:\n        case 1:\n            from lib import f\n            f()\n\n\nif __name__ == '__main__':\n    main(1)\n",
        "lib.py": CALLS,
    })
    idx = build_repo_index(tmp_path)
    res = compute_reachability("lib", "f", idx.entrypoints, idx.edges, idx.report)
    assert res.verdict is Verdict.REACHABLE
    assert all(e.confidence is not Confidence.LOW for e in res.path)


def test_two_cases_defining_one_name_are_ambiguous_not_confident(tmp_path):
    write_tree(tmp_path, {"m.py": "match v:\n    case 1:\n        def f():\n            pass\n    case _:\n        def f():\n            pass\n\nf()\n"})
    idx = build_repo_index(tmp_path)
    assert {n.qualname for n in idx.symbol_index["m"].nodes} == {"", "f@3", "f@6"}
    assert [e.callee_id for e in idx.edges] == ["?:f"]


def test_except_star_import_error_makes_both_sides_conditional(tmp_path):
    write_tree(tmp_path, {
        "m.py": "try:\n    from lib import f\nexcept* ImportError:\n    def f():\n        pass\n\nf()\n",
        "lib.py": CALLS,
    })
    idx = build_repo_index(tmp_path)
    assert [a.conditional for a in idx.report.import_tables["m"].aliases] == [True]
    assert [n.conditional for n in idx.symbol_index["m"].nodes if n.qualname == "f"] == [True]
    assert [e.callee_id for e in idx.edges if e.caller_id == "m"] == ["?:f"]
