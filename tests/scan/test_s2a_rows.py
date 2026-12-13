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


def _row(tmp_path, row, fn=None):
    r = getattr(mat, fn or f"materialize_{row.lower()}")(tmp_path)
    return r, assert_row(scan(r), label(row))


def test_row_E4(tmp_path):
    _row(tmp_path, "E4")


def test_row_E4w(tmp_path):
    _row(tmp_path, "E4w")


def test_row_T5(tmp_path):
    _row(tmp_path, "T5")


def test_row_T1(tmp_path):
    _r, by_id = _row(tmp_path, "T1")
    ev = by_id["SYNTH-0002"].evidence
    for key, wanted in label("T1")["evidence_contains"].items():
        assert set(wanted) <= set(ev[key]), (key, ev[key])


def test_t1_message_mentions_host_can_load_it(tmp_path):
    msg = scan(mat.materialize_t1(tmp_path)).findings[0].message
    assert "The server that runs your app" in msg and "can still load it" in msg


def test_row_T2(tmp_path):
    _row(tmp_path, "T2")


def test_row_T3(tmp_path):
    _row(tmp_path, "T3")


def test_row_T4(tmp_path):
    _row(tmp_path, "T4")


def test_row_T6(tmp_path):
    _row(tmp_path, "T6")


def test_row_T7(tmp_path):
    _row(tmp_path, "T7")


def test_t6_t7_message_has_incomplete_closure_sentence(tmp_path):
    for row in ("T6", "T7"):
        f = scan(getattr(mat, f"materialize_{row.lower()}")(tmp_path / row)).findings[0]
        assert f.message.endswith(" Some packages or files could not be analysed (see gaps), so an import may have been missed.")


def test_row_T9(tmp_path):
    r = mat.materialize_t9(tmp_path)
    res = scan(r)
    lab = label("T9")
    assert res.findings == [] and res.closure_complete is lab["closure_complete"] is True
    assert res.lead == lab["summary_lead"] and res.hint
    got = {(p["dist"], p["version"], p["status"]) for p in res.packages}
    for dist, exp in lab["inventory"].items():
        assert exp["status"] in {s for d, v, s in got if d == dist or dist.startswith("(unnamed")}
    assert {s for _d, _v, s in got} == {e["status"] for e in lab["inventory"].values()}
    assert "not_reachable" not in render_json(res)


@pytest.mark.parametrize("row", ["E2", "T2", "T3", "T4"])
def test_string_loaded_module_exists_in_dist_and_not_in_closure(tmp_path, row):
    from reachability.scan.closure import compute_closure
    from reachability.scan.combined import build_combined
    from reachability.scan.fetch import fetch_dists

    r = getattr(mat, f"materialize_{row.lower()}")(tmp_path)
    pins = [tuple(line.split("==")) for line in (r["app"] / "requirements.txt").read_text().split()]
    fetched = fetch_dists([(d, v) for d, v in pins], LocalDirFetcher(r["wheels"]), tmp_path / "store")
    dists = {d: fd.root for (d, _v), fd in fetched.dists.items() if fd.status == "fetched"}
    c = build_combined(r["app"], dists, tmp_path)
    try:
        closure = compute_closure(c)
        loaded = {
            "T2": "tzdata.zoneinfo.America", "T3": "sqlalchemy.dialects.postgresql.psycopg",
            "T4": "rest_framework", "E2": "langchain_openai.chat_models.base",
        }[row]
        assert c.module_origins()[loaded] != "app"  # the string-loaded module exists in the dist's stand-in wheel
        assert loaded not in closure.modules
    finally:
        c.close()
