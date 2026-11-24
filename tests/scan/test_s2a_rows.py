import json

import pytest

from reachability.scan.fetch import LocalDirFetcher
from reachability.scan.models import CLOSURE_GAP_KINDS
from reachability.scan.pipeline import run_scan
from reachability.scan.render import render_json, render_text
from tests.scan.s1_support import REPO_ROOT, mat

EVAL = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval"
ALLOWED_OTHER_GAPS = {"fix_commit_unavailable", "link_error", "metadata_skipped"}


def label(row):
    return json.loads((EVAL / row / "label.json").read_text())


def scan(r):
    return run_scan(r["app"], r["snapshot"], r["sha256"], LocalDirFetcher(r["wheels"]))


def assert_row(res, lab):
    """Field-by-field comparison with label.json, plus G1 (no not_reachable anywhere)."""
    by_id = {f.advisory_id: f for f in res.findings}
    assert set(by_id) == set(lab["advisories"]), (sorted(by_id), sorted(lab["advisories"]))
    for adv_id, exp in lab["advisories"].items():
        f = by_id[adv_id]
        assert f.verdict in exp["verdict"], (adv_id, f.verdict)
        assert f.evidence_level in exp["evidence_level"], (adv_id, f.evidence_level)
        assert (f.reason_code in exp["reason_code"]) if f.reason_code else (None in exp["reason_code"]), (adv_id, f.reason_code)
        assert f.message
    assert res.closure_complete is lab["closure_complete"]
    kinds = sorted({g.kind for g in res.gaps if g.kind in CLOSURE_GAP_KINDS})
    assert kinds == sorted(lab.get("closure_gap_kinds", []))
    assert {g.kind for g in res.gaps if g.kind not in CLOSURE_GAP_KINDS} <= ALLOWED_OTHER_GAPS
    inv = {p["dist"]: {"version": p["version"], "status": p["status"]} for p in res.packages if p["dist"]}
    for dist, exp in lab["inventory"].items():
        assert inv.get(dist) == exp, (dist, inv.get(dist))
    assert res.stats["closure_path_mismatch"] == 0
    assert "not_reachable" not in render_json(res) and "not_reachable" not in render_text(res)
    return by_id


def test_row_E2(tmp_path):
    res = scan(mat.materialize_e2(tmp_path))
    assert_row(res, label("E2"))
