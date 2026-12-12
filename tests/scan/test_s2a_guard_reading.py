"""DECISIONS §33 Part A: the level-2 guard reading, locked on the miniature lane (no network).

A partial path whose only link to the advisory's dist is a final unresolved `?:name` node does not
block level 2; one edge from a C(A) module to a module of the dist does. `path_proven` findings are
never level 2: covered by `test_dist_with_inbound_edge_from_closure_is_not_demoted` and
`test_path_through_module_outside_closure_is_not_demoted` in `test_s2a_levels.py`.
"""

from reachability.scan import pipeline as pl
from tests.scan.s1_support import FIX_KEY, advisory, lib_files, make_scan
from tests.scan.test_s1_target_codes import _run

CONN_OLD = "class Conn:\n    def __init__(self, x):\n        self.x = x + 1\n"
CONN_NEW = "class Conn:\n    def __init__(self, x):\n        self.x = x + 2\n"
CONN_DIFF = (
    "diff --git a/lib/core.py b/lib/core.py\n"
    "--- a/lib/core.py\n"
    "+++ b/lib/core.py\n"
    "@@ -1,3 +1,3 @@\n"
    " class Conn:\n"
    "     def __init__(self, x):\n"
    "-        self.x = x + 1\n"
    "+        self.x = x + 2\n"
)
# `obj.__init__(1)` on an unknown receiver is the unresolved callee `?:__init__` (the §32 Results shape).
INIT_CALL = "def main(obj):\n    return obj.__init__(1)\n\n\nif __name__ == '__main__':\n    main(None)\n"
# One real call from app code into `lib.core`. C(A) follows every import except TYPE_CHECKING-only ones,
# and L3 leaves a call through a TYPE_CHECKING import unresolved, so an edge from C(A) into a dist outside
# C(A) arises only when the closure misses an import; the test forces that miss, as the §32 item 2(d)
# test in test_s2a_levels.py does.
ONE_EDGE = "from lib.core import Conn\n\n\ndef make():\n    return Conn(1)\n"


def _conn_scan(tmp_path, app_files):
    return make_scan(
        tmp_path, app_files=app_files, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(CONN_OLD), ("lib", "2.0"): lib_files(CONN_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib", details="`Conn.__init__()` is vulnerable.")],
        fix_diffs={FIX_KEY: CONN_DIFF},
    )


def _capture_closure(monkeypatch, drop=None):
    seen = {}
    real = pl.compute_closure

    def spy(combined):
        seen["closure"] = real(combined)
        for m in [m for m in seen["closure"].modules if drop and m.startswith(drop)]:
            del seen["closure"].modules[m]
        seen["edges"] = list(combined.index.edges) + list(combined.link_edges)
        return seen["closure"]

    monkeypatch.setattr(pl, "compute_closure", spy)
    return seen


def test_unresolved_init_partial_path_exists_when_dist_is_imported(tmp_path):
    """Control: with `lib` in C(A), the engine pairs `?:__init__` with `lib.core:Conn.__init__`."""
    res = _run(_conn_scan(tmp_path, {"main.py": "import lib.core\n\n\n" + INIT_CALL}))
    (f,) = res.findings
    assert (f.verdict, f.reason_code, f.evidence_level) == ("unknown", "LOW_CONFIDENCE_PATH", "module_imported_by_app")
    assert f.partial_path[-1].callee == "?:__init__"
    assert not any(e.caller.startswith("lib") or e.callee.startswith("lib") for e in f.partial_path)


def test_only_unresolved_init_link_is_level2(tmp_path, monkeypatch):
    seen = _capture_closure(monkeypatch)
    res = _run(_conn_scan(tmp_path, {"main.py": INIT_CALL}))
    (f,) = res.findings
    assert (f.verdict, f.evidence_level, f.reason_code) == (
        "unknown", "package_installed_not_imported", "NOT_IMPORTED_BY_APP_CODE")
    assert f.path is None and f.partial_path is None
    assert seen["closure"].modules_of("lib") == []
    callees = {(e.caller_id.split(":", 1)[0], e.callee_id) for e in seen["edges"]}
    assert ("main", "?:__init__") in callees  # the only link from app code toward lib's target
    assert not any(e.callee_id.startswith("lib") for e in seen["edges"] if not e.caller_id.startswith("lib"))
    assert res.stats["closure_path_mismatch"] == 0


def test_one_edge_from_closure_into_dist_blocks_level2(tmp_path, monkeypatch):
    seen = _capture_closure(monkeypatch, drop="lib")
    res = _run(_conn_scan(tmp_path, {"main.py": INIT_CALL, "uses_lib.py": ONE_EDGE}))
    (f,) = res.findings
    closure = seen["closure"]
    assert closure.modules_of("lib") == [] and "uses_lib" in closure.modules  # lib is outside C(A)
    into_lib = [e for e in seen["edges"]
                if e.caller_id.split(":", 1)[0] in closure.modules and e.callee_id.startswith("lib.")]
    # One call site: L3's edge to `lib.core:Conn` plus the scan-side `constructor_init` link edge.
    assert into_lib and {(e.caller_id, e.lineno) for e in into_lib} == {("uses_lib:make", 5)}
    assert f.evidence_level != "package_installed_not_imported" and f.reason_code != "NOT_IMPORTED_BY_APP_CODE"
    assert res.stats["closure_path_mismatch"] == 1
