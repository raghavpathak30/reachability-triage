import hashlib
import json

from reachability.scan.render import render_json, render_text
from tests.scan.s1_support import REPO_ROOT, mat
from tests.scan.test_s2a_rows import scan

# sha256 of json.dumps(path, sort_keys=True, separators=(",", ":")) of E1b's finding on main (S1.6), captured at step 0.
E1B_PATH_SHA256 = "20704298d0edbf2c62295d56bdb5b6a0fa3ea844cfa816f2e5163fb4384ce982"
E1_LABEL = json.loads((REPO_ROOT / "tests/fixtures/app_scan/eval/E1/label.json").read_text())


def test_e1_is_level3_module_imported_by_app(tmp_path):
    (f,) = scan(mat.materialize_e1(tmp_path)).findings
    assert (f.verdict, f.evidence_level, f.reason_code) == (
        E1_LABEL["verdict"], E1_LABEL["evidence_level"], E1_LABEL["reason_code"])
    assert f.evidence_level == "module_imported_by_app"


def test_e1_label_reason_and_partial_path_end_unchanged(tmp_path):
    (f,) = scan(mat.materialize_e1(tmp_path)).findings
    assert f.partial_path[-1].callee in E1_LABEL["partial_path_may_end_at"] and f.path is None
    assert f.evidence["partial_path"][-1]["callee"] in E1_LABEL["partial_path_may_end_at"]


def test_e1b_path_bytes_unchanged_from_main(tmp_path):
    res = scan(mat.materialize_e1b(tmp_path))
    path = json.loads(render_json(res))["findings"][0]["path"]
    assert hashlib.sha256(json.dumps(path, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == E1B_PATH_SHA256


def test_e1b_still_path_proven_with_evidence_target(tmp_path):
    (f,) = scan(mat.materialize_e1b(tmp_path)).findings
    assert (f.verdict, f.evidence_level) == ("reachable", "path_proven")
    assert f.evidence["target"]["node_id"] == "anyio._core._subprocesses:open_process"
    assert f.evidence["start_point"] == f.path[0].caller


def test_e1_e1b_zero_not_reachable(tmp_path):
    for fn, sub in ((mat.materialize_e1, "a"), (mat.materialize_e1b, "b")):
        res = scan(fn(tmp_path / sub))
        assert "not_reachable" not in render_json(res) and "not_reachable" not in render_text(res)
        assert res.stats["closure_path_mismatch"] == 0
