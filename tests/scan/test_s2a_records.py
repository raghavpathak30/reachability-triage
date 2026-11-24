import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from reachability.scan.advisories import build_report, load_snapshot
from reachability.scan.inventory import build_inventory
from reachability.scan.reasons import ALLOWED_LEVELS
from tests.scan.s1_support import REPO_ROOT

EVAL = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval"
SYNTH = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "advisories" / "synthetic"
ROWS = ["E2", "E4", "E4w", "T1", "T2", "T3", "T4", "T5", "T6", "T7"]
SYNTH_PIN = {
    "SYNTH-0001": ("dkimpy", "1.1.8"),
    "SYNTH-0002": ("httptools", "0.6.4"),
    "SYNTH-0003": ("tzdata", "2024.2"),
    "SYNTH-0004": ("psycopg", "3.2.3"),
    "SYNTH-0005": ("djangorestframework", "3.15.2"),
}


def test_e4_record_is_verbatim_osv_member():
    snap = Path.home() / "osv-snapshots" / "osv-pypi-2026-11-12.zip"
    if not snap.is_file():
        pytest.skip("local OSV snapshot not present")
    with zipfile.ZipFile(snap) as z:
        member = z.read("GHSA-7735-w2jp-gvg6.json")
    assert member == (EVAL / "E4" / "advisories" / "GHSA-7735-w2jp-gvg6.json").read_bytes()


@pytest.mark.parametrize("adv_id", sorted(SYNTH_PIN))
def test_synth_records_are_osv_shaped_and_match_pinned_version(adv_id, tmp_path):
    dist, version = SYNTH_PIN[adv_id]
    rec = json.loads((SYNTH / f"{adv_id}.json").read_text())
    assert rec["id"] == adv_id and rec["affected"][0]["package"]["name"] == dist
    app = tmp_path / "app"
    app.mkdir()
    (app / "requirements.txt").write_text(f"{dist}=={version}\n")
    snap = tmp_path / "osv-pypi-2026-11-12.zip"
    with zipfile.ZipFile(snap, "w") as z:
        z.writestr(f"{adv_id}.json", json.dumps(rec))
    report = build_report(build_inventory(app), load_snapshot(snap, hashlib.sha256(snap.read_bytes()).hexdigest()))
    (m,) = report.findings
    assert (m.dist, m.version) == (dist, version)
    assert m.fixed_in == ("1.1.9" if adv_id == "SYNTH-0001" else "none")


def test_labels_have_required_keys():
    levels = {lv for allowed in ALLOWED_LEVELS.values() for lv in allowed}
    ids = []
    for row in ROWS:
        label = json.loads((EVAL / row / "label.json").read_text())
        ids.append(label["id"])
        assert {"advisories", "inventory", "closure_complete", "closure_gap_kinds"} <= set(label)
        for exp in label["advisories"].values():
            assert set(exp["evidence_level"]) <= levels
    assert sorted(ids) == sorted(ROWS)
