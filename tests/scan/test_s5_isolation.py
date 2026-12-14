"""S5 (DECISIONS §42 items 2 and 4): duplicate module names and per-dist isolation of index failures."""

import json
import re

import pytest

from reachability.scan import combined as cmb
from reachability.scan.closure import compute_closure, module_name_collisions
from reachability.scan.combined import CombinedIndexError, build_combined
from reachability.scan.fetch import LocalDirFetcher
from reachability.scan.models import CLOSURE_GAP_KINDS
from reachability.scan.pipeline import run_scan
from reachability.scan.render import render_json, render_text
from tests.conftest import write_tree
from tests.scan.s1_support import APP_CALLS_F, LIB_NEW, LIB_OLD, advisory, lib_files, make_scan

CALLS = "def f():\n    print()\n"
# One name, two files, different line numbers: the shape that made the edge walk raise.
LIGHTRAG = {
    "lightrag/__init__.py": "",
    "lightrag/llm.py": "import os\n\n\ndef old():\n    print()\n",
    "lightrag/llm/__init__.py": "def new():\n    print()\n",
    "lightrag/llm/openai.py": CALLS,
}


def _gaps(c, kind):
    return [(g.dist, g.detail) for g in c.gaps if g.kind == kind]


@pytest.fixture
def combine(tmp_path):
    made = []

    def make(app, dists=None):
        write_tree(tmp_path / "app", app)
        roots = {}
        for name, files in (dists or {}).items():
            roots[name] = write_tree(tmp_path / "d" / name, files)
        made.append(build_combined(tmp_path / "app", roots))
        return made[-1]

    yield make
    for c in made:
        c.close()


def _modules(c):
    return {m.dotted_name for m in c.index.report.modules}


# ---- B1 -------------------------------------------------------------------------------------


def test_comfyui_layout_is_indexed(combine):
    # comfy/ has no __init__.py but a child package, so it is an import root and comfy/utils.py is `utils` too
    c = combine({
        "utils/__init__.py": "",
        "utils/extra_config.py": CALLS,
        "comfy/utils.py": "import os\n\n\n" + CALLS,
        "comfy/sub/__init__.py": "",
        "main.py": "import utils.extra_config\n",
    })
    assert c.display_path(next(m.file_path for m in c.index.report.modules if m.dotted_name == "utils")) == "app/utils/__init__.py"
    [(dist, detail)] = _gaps(c, "shadowed_module")
    assert dist is None and "app/comfy/utils.py" in detail and "app/utils/__init__.py" in detail
    assert module_name_collisions(c) == 1


def test_lightrag_layout_keeps_the_dist(combine):
    c = combine({"main.py": "import lightrag.llm.openai\n"}, {"lightrag-hku": LIGHTRAG})
    assert {"lightrag", "lightrag.llm", "lightrag.llm.openai"} <= _modules(c)
    assert "new" in {n.qualname for n in c.index.symbol_index["lightrag.llm"].nodes}
    [(dist, detail)] = _gaps(c, "shadowed_module")
    assert dist == "lightrag-hku" and "lightrag-hku/lightrag/llm.py" in detail
    assert not _gaps(c, "index_error")


def test_app_module_wins_over_a_package_in_a_wheel(combine):
    c = combine({"utils.py": CALLS}, {"w": {"utils/__init__.py": "x = 1\n\n\n" + CALLS, "utils/a.py": ""}})
    assert c.module_origins()["utils"] == "app"
    assert [d for d, _ in _gaps(c, "shadowed_module")] == ["w"]


def test_package_wins_between_two_wheels(combine):
    c = combine({"main.py": ""}, {"aa": {"ns.py": CALLS}, "bb": {"ns/__init__.py": "x = 1\n\n\n" + CALLS}})
    assert c.module_origins()["ns"] == "bb"
    assert [d for d, _ in _gaps(c, "shadowed_module")] == ["aa"]


def test_dotted_file_name_is_a_collision_gap(combine):
    c = combine({"main.py": ""}, {"w": {"a/b.py": CALLS, "a.b.py": "x = 1\n\n\n" + CALLS}})
    assert [(d, "w/a.b.py" in t) for d, t in _gaps(c, "collision")] == [("w", True)]
    assert not _gaps(c, "shadowed_module")


def test_file_the_index_never_reads_shadows_nothing(combine):
    # directories named `dist` are excluded by the index, so pkg/dist.py stays the only `pkg.dist`
    c = combine({"main.py": ""}, {"w": {"pkg/__init__.py": "", "pkg/dist.py": CALLS, "pkg/dist/__init__.py": ""}})
    assert "pkg.dist" in _modules(c) and not _gaps(c, "shadowed_module")


def test_new_kinds_count_as_closure_gaps():
    assert {"shadowed_module", "index_error"} <= CLOSURE_GAP_KINDS


# ---- B2 in the scan -------------------------------------------------------------------------


def test_closure_follows_match_and_except_star_imports_from_the_index(combine):
    c = combine(
        {"main.py": "match v:\n    case 1:\n        import in_match\ntry:\n    pass\nexcept* ValueError:\n    import in_star\n"},
        {"d": {"in_match.py": "", "in_star.py": ""}},
    )
    assert {a.local_name for a in c.index.report.import_tables["main"].aliases} == {"in_match", "in_star"}
    assert {"in_match", "in_star"} <= set(compute_closure(c).modules)


# ---- B3 -------------------------------------------------------------------------------------


def _break(monkeypatch, marker, exc=RuntimeError, when=None):
    """Make the real index step raise whenever the root holds a file named `marker`."""
    real = cmb.build_repo_index
    calls = []

    def fake(root):
        calls.append(root)
        hits = [p for p in sorted(root.rglob(marker))]
        if hits and (when is None or when(root)):
            raise exc(f"cannot index {hits[0]}")
        return real(root)

    monkeypatch.setattr(cmb, "build_repo_index", fake)
    return calls


@pytest.mark.parametrize("n,bad", [(8, 3), (145, 24)])
def test_one_bad_dist_among_good_ones_drops_only_itself(combine, monkeypatch, n, bad):
    dists = {f"d{i:03}": {f"mod{i}.py": CALLS} for i in range(n)}
    dists[f"d{bad:03}"]["poison.py"] = ""
    _break(monkeypatch, "poison.py")
    c = combine({"main.py": ""}, dists)
    [(dist, detail)] = _gaps(c, "index_error")
    assert dist == f"d{bad:03}"
    assert re.fullmatch(rf"{dist}: RuntimeError: cannot index {dist}/poison\.py", detail), detail
    assert set(c.module_origins().values()) == {"app", *dists} - {dist}
    assert set(c.index_errors) == {dist}


def test_several_bad_dists_are_each_named(combine, monkeypatch):
    dists = {f"d{i:02}": {f"mod{i}.py": CALLS} for i in range(30)}
    for i in (0, 7, 8, 29):
        dists[f"d{i:02}"][f"p{i}/poison.py"] = ""
    _break(monkeypatch, "poison.py")
    c = combine({"main.py": ""}, dists)
    assert [d for d, _ in _gaps(c, "index_error")] == ["d00", "d07", "d08", "d29"]


def test_dists_that_only_fail_together_lose_one_dist(combine, monkeypatch):
    dists = {f"d{i:02}": {f"mod{i}.py": CALLS} for i in range(20)}
    _break(monkeypatch, "mod4.py", when=lambda r: (r / "mod13.py").exists())
    c = combine({"main.py": ""}, dists)
    assert [d for d, _ in _gaps(c, "index_error")] == ["d13"]
    assert "mod4" in _modules(c) and "mod19" in _modules(c)


def test_healthy_scan_is_built_once(combine, monkeypatch):
    calls = _break(monkeypatch, "poison.py")
    combine({"main.py": ""}, {"a": {"a.py": ""}, "b": {"b.py": ""}})
    assert len(calls) == 1


def test_bad_app_file_is_dropped_and_named(combine, monkeypatch):
    _break(monkeypatch, "poison.py")
    c = combine({"main.py": CALLS, "pkg/__init__.py": "", "pkg/poison.py": ""}, {"a": {"a.py": ""}})
    [(dist, detail)] = _gaps(c, "index_error")
    assert dist is None and detail.startswith("app/pkg/poison.py: RuntimeError: ")
    assert {"main", "pkg", "a"} <= _modules(c) and c.index_errors == {}


def test_bad_app_file_and_bad_dist_together(combine, monkeypatch):
    _break(monkeypatch, "poison*.py")
    c = combine({"main.py": CALLS, "poison.py": ""}, {"a": {"a.py": ""}, "b": {"poison2.py": ""}})
    assert sorted(str(d) for d, _ in _gaps(c, "index_error")) == ["None", "b"]
    assert {"main", "a"} <= _modules(c)


def test_index_that_never_works_is_a_tool_error(tmp_path, monkeypatch):
    write_tree(tmp_path / "app", {"main.py": ""})

    def fake(root):
        raise RuntimeError("always")

    monkeypatch.setattr(cmb, "build_repo_index", fake)
    with pytest.raises(CombinedIndexError, match="RuntimeError: always"):
        build_combined(tmp_path / "app", {})


def test_error_text_is_one_short_line_without_the_temp_root(combine, monkeypatch):
    real = cmb.build_repo_index

    def fake(root):
        if (root / "bad.py").exists():
            raise ValueError(f"{root}/bad.py\x1b[31m\nsecond line " + "x" * 5000)
        return real(root)

    monkeypatch.setattr(cmb, "build_repo_index", fake)
    c = combine({"main.py": ""}, {"b": {"bad.py": ""}})
    [(_, detail)] = _gaps(c, "index_error")
    assert "rscan-" not in detail and "\n" not in detail and "\x1b" not in detail and len(detail) < 400


# ---- B3 and B4 through the scan ---------------------------------------------------------------


def _scan(tmp_path, monkeypatch, progress=None, app=None):
    s = make_scan(
        tmp_path,
        app_files=app or {"main.py": APP_CALLS_F},
        pins={"lib": "1.0", "badpkg": "1.0", "other": "1.0"},
        wheels={
            ("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW),
            ("badpkg", "1.0"): {"badpkg/__init__.py": CALLS, "badpkg/poison.py": ""},
            ("badpkg", "2.0"): {"badpkg/__init__.py": CALLS},
            ("other", "1.0"): {"other/__init__.py": ""},
        },
        advisories=[
            advisory("GHSA-aaaa-bbbb-0001", "lib"),
            advisory("GHSA-aaaa-bbbb-0002", "badpkg"),
            advisory("GHSA-aaaa-bbbb-0003", "badpkg", fixed=None),
        ],
    )
    _break(monkeypatch, "poison.py")
    return run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), progress=progress)


def test_findings_of_a_bad_dist_say_it_could_not_be_indexed(tmp_path, monkeypatch):
    res = _scan(tmp_path, monkeypatch)
    by_id = {f.advisory_id[-4:]: f for f in res.findings}
    assert by_id["0001"].verdict == "reachable"
    bad = by_id["0002"]
    assert (bad.verdict, bad.reason_code, bad.evidence_level) == ("unknown", "NO_CANDIDATE", "no_target_symbol")
    assert bad.detail == "index failed: RuntimeError: cannot index badpkg/badpkg/poison.py"
    assert "badpkg" in bad.message and "could not be indexed" in bad.message
    assert "points to a Python function" not in bad.message
    assert by_id["0003"].reason_code == "NO_FIX_VERSION"


def test_json_and_text_count_the_bad_dist(tmp_path, monkeypatch):
    res = _scan(tmp_path, monkeypatch)
    doc = json.loads(render_json(res))
    assert [g["dist"] for g in doc["gaps"] if g["kind"] == "index_error"] == ["badpkg"]
    assert (doc["stats"]["index_errors"], doc["stats"]["packages_to_index"]) == (1, 3)
    assert doc["closure_complete"] is False
    lines = render_text(res).splitlines()
    assert any(line.startswith("1 of 3 packages could not be analysed") for line in lines)
    assert lines[-1].startswith("closure incomplete")


def test_text_is_silent_when_every_dist_is_indexed(tmp_path):
    s = make_scan(tmp_path, app_files={"main.py": APP_CALLS_F}, pins={"lib": "1.0"},
                  wheels={("lib", "1.0"): lib_files(LIB_OLD)}, advisories=[])
    text = render_text(run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"])))
    assert "could not be analysed" not in text


def test_dropped_app_files_are_counted_in_the_text(tmp_path, monkeypatch):
    res = _scan(tmp_path, monkeypatch, app={"main.py": APP_CALLS_F, "poison.py": ""})
    assert any(line.startswith("1 app file could not be analysed") for line in render_text(res).splitlines())
    assert next(f for f in res.findings if f.advisory_id.endswith("0001")).verdict == "reachable"


def test_verbose_progress_names_each_bad_dist(tmp_path, monkeypatch):
    notes = []
    _scan(tmp_path, monkeypatch, progress=notes.append)
    assert any("badpkg: RuntimeError: cannot index" in n and n.startswith("could not be analysed: ") for n in notes)


def test_os_error_text_holds_no_local_path(combine, monkeypatch, tmp_path):
    real = cmb.shutil.copyfile

    def fake(src, dest):
        if src.name == "gone.py":
            raise FileNotFoundError(2, "No such file or directory", str(src))
        return real(src, dest)

    monkeypatch.setattr(cmb.shutil, "copyfile", fake)
    c = combine({"main.py": ""}, {"b": {"gone.py": ""}})
    assert _gaps(c, "index_error") == [("b", "b: FileNotFoundError: No such file or directory")]
