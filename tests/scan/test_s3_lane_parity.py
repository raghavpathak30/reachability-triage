"""The miniature lane gives the real-wheel lane's recorded outcome on every row (DECISIONS §35 Results).

eval/real_lane_outcome.json is the compact form of a real-lane run. It is a record of what the scan
said, not a label: E6's recorded outcome failed G2 until the exception in DECISIONS §36. Rewrite it only from a new real-lane run:

    python scripts/run_scan_eval.py --lane=real --json OUT.json
    PYTHONPATH=src python -m tests.scan.test_s3_lane_parity OUT.json
"""

import json
import sys

import tests.scan.s1_support  # noqa: F401  (puts scripts/ on sys.path)
import run_scan_eval as ev

OUTCOME = ev.EVAL_DIR / "real_lane_outcome.json"


def compact(findings, scan):
    return {
        "findings": [
            {
                "advisory_id": f["advisory_id"], "verdict": f["verdict"], "evidence_level": f["evidence_level"],
                "reason_code": f["reason_code"], "final_callee": f["path"][-1]["callee"] if f["path"] else None,
                "targets": {t["node_id"]: [t["confidence"], t["named"], t["in_fix_commit"]] for t in f["targets"]},
            }
            for f in findings
        ],
        "closure_complete": scan["closure_complete"],
        "gap_kinds": sorted({g["kind"] for g in scan["gaps"]}),
    }


def test_miniature_lane_matches_the_recorded_real_lane():
    reports, attempts = ev.run_lane("miniature")
    assert attempts == []
    got = {r.row: compact(r.findings, r.result) for r in reports}
    assert got == json.loads(OUTCOME.read_text())


if __name__ == "__main__":
    doc = json.loads(open(sys.argv[1]).read())
    assert doc["lane"] == "real"
    rows = {row: compact(r["findings"], r["scan"]) for row, r in doc["rows"].items()}
    OUTCOME.write_text(json.dumps(rows, indent=1) + "\n")
