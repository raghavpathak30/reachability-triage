"""`scripts/run_engine_eval.py`: gates on synthetic rows, the real 30-fixture run, and the verdict record (DECISIONS §39)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_engine_eval as ev  # noqa: E402


def _row(**overrides) -> dict:
    row = {
        "id": "01_direct_console_entrypoint",
        "verdict": "reachable",
        "allowed_verdicts": ["reachable"],
        "decidable": True,
        "pass": True,
        "reason": None,
        "error": None,
    }
    row.update(overrides)
    return row


def _clean_rows() -> list[dict]:
    rows = [_row()]
    rows += [_row(id=f"nr{i}", verdict="not_reachable", allowed_verdicts=["not_reachable"]) for i in range(7)]
    rows += [
        _row(id=f"t{i}", verdict="reachable_only_from_tests", allowed_verdicts=["reachable_only_from_tests"])
        for i in range(2)
    ]
    return rows


def test_clean_rows_pass():
    assert ev.evaluate_gates(_clean_rows())["overall_pass"] is True


def test_g1_fails_on_one_false_not_reachable():
    gates = ev.evaluate_gates(_clean_rows() + [_row(id="x", verdict="not_reachable", allowed_verdicts=["unknown"])])
    assert gates["G1"] == {"pass": False, "offending_fixtures": ["x"]}
    assert gates["overall_pass"] is False


@pytest.mark.parametrize(("misses", "passes"), [(1, True), (2, False)])
def test_g2_tolerates_exactly_one_miss(misses, passes):
    rows = _clean_rows()
    for row in rows[1 : 1 + misses]:
        row["verdict"] = "unknown"
    gates = ev.evaluate_gates(rows)
    assert gates["G2"]["pass"] is passes
    assert gates["overall_pass"] is passes


def test_g3_tolerates_no_miss():
    rows = _clean_rows()
    rows[-1]["verdict"] = "reachable"
    gates = ev.evaluate_gates(rows)
    assert gates["G3"]["pass"] is False and gates["overall_pass"] is False


def test_g4_is_reported_only():
    gates = ev.evaluate_gates(_clean_rows() + [_row(id="u", verdict="unknown")])
    assert gates["G4"]["fixtures"] == ["u"] and gates["overall_pass"] is True


def test_g5_fails_on_a_crash():
    gates = ev.evaluate_gates(_clean_rows() + [_row(id="boom", verdict=None, error="ValueError: x")])
    assert gates["G5"]["crashed_fixtures"] == ["boom"] and gates["overall_pass"] is False


def test_verdict_drift_reports_changed_missing_and_extra():
    rows = [_row(id="a", verdict="unknown"), _row(id="b"), _row(id="new")]
    assert ev.verdict_drift(rows, {"a": "reachable", "b": "reachable", "gone": "unknown"}) == [
        "a: recorded reachable, got unknown",
        "gone: recorded unknown, not run",
        "new: not recorded, got reachable",
    ]


def test_run_matches_the_protocol_pools_and_the_record():
    rows = ev.run_engine_eval()
    assert len(rows) == 30
    gates = ev.evaluate_gates(rows)
    assert (gates["G2"]["total"], gates["G2"]["threshold"], gates["G3"]["total"]) == (7, 6, 2)
    assert sum(r["decidable"] for r in rows) == 17
    assert gates["overall_pass"] is True
    # Every verdict carries evidence: a path, or the reason none was found.
    assert all(r["path"] or r["reason"] for r in rows)
    assert ev.verdict_drift(rows, ev.recorded_verdicts()) == []


def test_main_exit_code_follows_the_record(tmp_path, monkeypatch, capsys):
    assert ev.main() == 0
    assert "30/30 identical" in capsys.readouterr().out
    record = json.loads(ev.RECORD_FILE.read_text())
    record["verdicts"]["22_opaque_dispatch_collateral_unknown"] = "reachable"
    changed = tmp_path / "record.json"
    changed.write_text(json.dumps(record))
    monkeypatch.setattr(ev, "RECORD_FILE", changed)
    assert ev.main() == 1
    assert "22_opaque_dispatch_collateral_unknown: recorded reachable, got unknown" in capsys.readouterr().out


def test_measure_fixture_turns_a_crash_into_an_error_row(tmp_path, monkeypatch):
    def boom(_root):
        raise RuntimeError("boom")

    monkeypatch.setattr(ev, "build_repo_index", boom)
    row = ev.measure_fixture(ev.discover_fixtures()[0])
    assert row["error"] == "RuntimeError: boom" and row["pass"] is False and row["verdict"] is None
