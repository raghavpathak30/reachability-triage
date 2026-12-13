"""DECISIONS §34 items 2-3: possible_unseen_importers on level-2 findings (miniature lane, no network)."""

import json

import pytest

from reachability.scan import pipeline as pl
from reachability.scan.fetch import FetchBudget
from reachability.scan.inventory import build_inventory
from reachability.scan.render import render_json
from reachability.scan.wheel_extract import MAX_METADATA_BYTES
from tests.scan.s1_support import LIB_NEW, LIB_OLD, advisory, lib_files, make_scan
from tests.scan.test_s1_target_codes import _run

# The §33 fsspec shape: the app imports `tok`; tok -> hub -> lib; lib has the advisory.
EDGES = {"myapp": ["tok", "hub"], "tok": ["hub"], "hub": ["lib"], "lib": []}
APP = "import tok\n"
HUB = {"hub/__init__.py": ""}
TOK = {"tok/__init__.py": ""}
SENTENCE = " `tok`, which we could not analyse, depends on it, so it may be imported by code we did not see."


def _lock(edges):
    out = ['version = 1\nrevision = 3\nrequires-python = ">=3.13"\n']
    for name, deps in edges.items():
        root = name == "myapp"
        out.append(
            f'[[package]]\nname = "{name}"\nversion = "1.0"\n'
            + ('source = { virtual = "." }\n' if root else 'source = { registry = "https://pypi.org/simple" }\n')
            + "dependencies = [\n"
            + "".join("    " + (d if d.startswith("{") else f'{{ name = "{d}" }}') + ",\n" for d in deps)
            + "]\n"
        )
    return "\n".join(out)


def _scan(tmp_path, *, edges=EDGES, app=APP, wheels=None, lock=True, wheel_meta=None):
    built = {"hub": HUB} if wheels is None else wheels
    s = make_scan(
        tmp_path, app_files={"main.py": app}, pins={d: "1.0" for d in edges if d != "myapp"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW),
                **{(d, "1.0"): files for d, files in built.items()}},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")], wheel_meta=wheel_meta,
    )
    if lock:
        (s["app"] / "requirements.txt").unlink()
        (s["app"] / "uv.lock").write_text(_lock(edges))
    return s


def _one(s):
    res = _run(s)
    (f,) = res.findings
    assert (f.verdict, f.evidence_level, f.reason_code) == (
        "unknown", "package_installed_not_imported", "NOT_IMPORTED_BY_APP_CODE")
    return f, res


def test_chain_through_unfetched_imported_dist_is_listed(tmp_path):
    f, res = _one(_scan(tmp_path))
    assert any(g.kind == "no_wheel" and g.dist == "tok" for g in res.gaps)
    assert f.evidence["possible_unseen_importers"] == [{"dist": "tok", "chain": ["tok", "hub", "lib"]}]
    assert "dependency_graph" not in f.evidence
    assert f.message.endswith(SENTENCE)
    assert json.loads(render_json(res))["findings"][0]["evidence"] == f.evidence


def test_same_graph_with_the_dist_fetched_is_empty(tmp_path):
    f, res = _one(_scan(tmp_path, wheels={"hub": HUB, "tok": TOK}))
    assert res.closure_complete
    assert f.evidence["possible_unseen_importers"] == [] and "dependency_graph" not in f.evidence
    assert "could not analyse" not in f.message


def test_requirements_txt_has_no_graph(tmp_path):
    f, _ = _one(_scan(tmp_path, lock=False))
    assert f.evidence["possible_unseen_importers"] is None
    assert f.evidence["dependency_graph"] == "unavailable"
    assert "could not analyse, depends" not in f.message


@pytest.mark.parametrize("app", [
    "x = 1\n",
    "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    import tok\n",
    "import toks\n",
])
def test_dist_not_imported_from_closure_does_not_count(tmp_path, app):
    f, res = _one(_scan(tmp_path, app=app))
    assert any(g.dist == "tok" for g in res.gaps)
    assert f.evidence["possible_unseen_importers"] == []
    assert "depends on it" not in f.message


def test_imported_unfetched_dist_that_does_not_depend_on_it_is_not_listed(tmp_path):
    edges = {"myapp": ["tok", "hub"], "tok": [], "hub": ["lib"], "lib": []}
    assert _one(_scan(tmp_path, edges=edges))[0].evidence["possible_unseen_importers"] == []


def test_import_by_a_dist_in_the_closure_counts(tmp_path):
    edges = {"myapp": ["mid", "hub"], "mid": ["tok"], "tok": ["hub"], "hub": ["lib"], "lib": []}
    s = _scan(tmp_path, edges=edges, app="import mid\n",
              wheels={"hub": HUB, "mid": {"mid/__init__.py": "def g():\n    from tok import T\n"}})
    assert [e["dist"] for e in _one(s)[0].evidence["possible_unseen_importers"]] == ["tok"]


@pytest.mark.parametrize("app", ["import ns.tok_x\n", "from ns import tok_x\n", "from ns.tok_x.sub import a\n"])
def test_namespace_import_matches_the_dotted_prefix(tmp_path, app):
    edges = {"myapp": ["ns-tok-x", "lib"], "ns-tok-x": ["lib"], "lib": []}
    f, _ = _one(_scan(tmp_path, edges=edges, app=app, wheels={}))
    assert f.evidence["possible_unseen_importers"] == [{"dist": "ns-tok-x", "chain": ["ns-tok-x", "lib"]}]


def test_import_that_resolves_to_an_app_module_is_not_the_dist(tmp_path):
    s = _scan(tmp_path)
    (s["app"] / "tok.py").write_text("x = 1\n")
    assert _one(s)[0].evidence["possible_unseen_importers"] == []


def test_list_is_sorted_and_chain_is_shortest(tmp_path):
    edges = {"myapp": ["zed", "tok", "hub"], "zed": ["hub", "lib"], "tok": ["zed", "hub"], "hub": ["lib"], "lib": []}
    f, _ = _one(_scan(tmp_path, edges=edges, app="import zed\nimport tok\n"))
    assert f.evidence["possible_unseen_importers"] == [
        {"dist": "tok", "chain": ["tok", "hub", "lib"]}, {"dist": "zed", "chain": ["zed", "lib"]}]
    assert f.message.endswith(SENTENCE)  # names the first only


def test_edge_with_false_marker_is_not_in_the_graph(tmp_path):
    edges = {"myapp": ["tok", "hub"], "tok": ["{ name = \"hub\", marker = \"sys_platform == 'win32'\" }"],
             "hub": ["lib"], "lib": []}
    assert _one(_scan(tmp_path, edges=edges))[0].evidence["possible_unseen_importers"] == []


def test_dependency_cycle_terminates(tmp_path):
    edges = {"myapp": ["tok", "hub", "lib"], "tok": ["hub"], "hub": ["tok"], "lib": []}
    assert _one(_scan(tmp_path, edges=edges))[0].evidence["possible_unseen_importers"] == []


def test_budget_gap_counts(tmp_path, monkeypatch):
    # cap 3: lib 1.0, lib 2.0, hub; tok is cut
    monkeypatch.setattr(pl, "FetchBudget", lambda clock: FetchBudget(max_dists=3, clock=clock))
    f, res = _one(_scan(tmp_path, wheels={"hub": HUB, "tok": TOK}))
    assert any(g.kind == "budget" and g.dist == "tok" for g in res.gaps)
    assert [e["dist"] for e in f.evidence["possible_unseen_importers"]] == ["tok"]


def test_metadata_skipped_gap_of_the_installed_wheel_counts(tmp_path):
    meta = {("tok", "1.0"): {"metadata_requires": ("a" * MAX_METADATA_BYTES,)}}
    f, res = _one(_scan(tmp_path, wheels={"hub": HUB, "tok": TOK}, wheel_meta=meta))
    assert any(g.kind == "metadata_skipped" and g.dist == "tok" for g in res.gaps)
    assert [e["dist"] for e in f.evidence["possible_unseen_importers"]] == ["tok"]


def test_gap_about_a_fix_wheel_does_not_count(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": "import tok\n"}, pins={},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW), ("tok", "1.0"): TOK},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib"), advisory("GHSA-dddd-eeee-ffff", "tok")],
    )
    (s["app"] / "requirements.txt").unlink()
    (s["app"] / "uv.lock").write_text(_lock({"myapp": ["tok"], "tok": ["lib"], "lib": []}))
    res = _run(s)
    assert any(g.kind == "no_wheel" and g.detail.startswith("tok==2.0") for g in res.gaps)
    (f,) = [f for f in res.findings if f.dist == "lib"]
    assert f.evidence["possible_unseen_importers"] == []


def test_inventory_keeps_the_walked_edges_for_uv_lock_only(tmp_path):
    s = _scan(tmp_path)
    assert build_inventory(s["app"]).dependency_graph == {"tok": ("hub",), "hub": ("lib",)}
    assert build_inventory(_scan(tmp_path / "r", lock=False)["app"]).dependency_graph is None


def test_inventory_graph_includes_switched_on_extras_only(tmp_path):
    lock = _lock({"myapp": ['{ name = "tok", extra = ["on"] }'], "tok": [], "a": [], "b": []}).replace(
        'name = "tok"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\ndependencies = [\n]\n',
        'name = "tok"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n\n'
        '[package.optional-dependencies]\non = [{ name = "a" }]\noff = [{ name = "b" }]\n')
    (tmp_path / "uv.lock").write_text(lock)
    assert build_inventory(tmp_path).dependency_graph == {"tok": ("a",)}
