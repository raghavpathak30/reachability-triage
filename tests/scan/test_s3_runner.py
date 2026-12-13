"""scripts/run_scan_eval.py: each hard gate fails when it should (synthetic scan results, no row is scanned here)."""

import hashlib
import json
import socket
from pathlib import Path

import pytest

import tests.scan.s1_support  # noqa: F401  (puts scripts/ on sys.path)
import run_scan_eval as ev
from reachability.scan.models import Finding, Gap, PathEdge, ScanResult

TRUE = "lib.core:f"
ADV = "GHSA-aaaa-bbbb-cccc"
INV = [("lib", "1.0", "pinned")]


def finding(**kw):
    base = dict(
        advisory_id=ADV, aliases=[], dist="lib", version="1.0", fixed_in="2.0", verdict="unknown",
        evidence_level="module_imported_by_app", reason_code="NO_PATH_FOUND", message="m",
    )
    return Finding(**{**base, **kw})


def proven(end=TRUE):
    return finding(verdict="reachable", evidence_level="path_proven", reason_code=None,
                   path=[PathEdge("app/main.py", 1, "main:main", end)])


def result(*findings, **kw):
    base = dict(
        snapshot_date="2026-12-12", snapshot_sha256="0" * 64, target_env="t", app_root=".", lead=None,
        lockfile="requirements.txt", hint=None,
        packages=[{"dist": "lib", "version": "1.0", "status": "pinned", "wheel_status": "fetched"}],
        malicious=[], findings=list(findings), gaps=[], closure_complete=True, closure_gaps=0, stats={}, timings={},
    )
    return ScanResult(**{**base, **kw})


def label(**kw):
    base = {
        "advisories": {ADV: {"verdict": ["reachable", "unknown"],
                             "evidence_level": ["path_proven", "module_imported_by_app"], "true_symbols": [TRUE]}},
        "inventory": {"lib": {"version": "1.0", "status": "pinned"}},
        "closure_complete": True, "closure_gap_kinds": [], "malicious": [], "summary_lead": None,
    }
    return {**base, **kw}


def failed(res, lab=None, row="E5", inventory=INV):
    return set(ev.check_row(row, lab or label(), res, inventory).failures)


def test_clean_rows_pass():
    assert failed(result(finding())) == set()
    assert failed(result(proven())) == set()


@pytest.fixture(autouse=True)
def _plain_text(monkeypatch):
    # render_text needs full stats; the synthetic results only need its first line
    monkeypatch.setattr(ev, "render_text", lambda r: (r.lead or "findings") + "\n")


def test_g1_fails_on_not_reachable_anywhere():
    assert "G1" in failed(result(finding(message="not_reachable")))


def test_g2_verdict_level_reason_missing_extra():
    assert failed(result(finding(verdict="reachable_only_from_tests"))) == {"G2"}
    assert failed(result(finding(evidence_level="no_target_symbol", reason_code="NO_CANDIDATE"))) == {"G2"}
    assert failed(result(finding(reason_code="NO_WHEEL"))) == {"G2"}  # not a level-3 code in the registry
    assert failed(result()) == {"G2"}
    assert failed(result(finding(), finding(advisory_id="GHSA-zzzz-zzzz-zzzz"))) == {"G2"}


def test_g2_uses_the_rows_reason_set_when_it_has_one():
    lab = label()
    lab["advisories"][ADV]["reason_code"] = ["OPAQUE_CALL"]
    assert failed(result(finding()), lab) == {"G2"}
    assert failed(result(finding(reason_code="OPAQUE_CALL")), lab) == set()


def test_budget_never_passes():
    assert failed(result(finding(reason_code="SCAN_BUDGET"))) == {"G2"}
    assert failed(result(finding(), gaps=[Gap("budget", "lib", "cut")])) == {"G2"}


def test_g3_wrong_function_fails_on_any_row_and_e1b_must_be_proven():
    assert failed(result(proven("lib.core:other"))) == {"G3"}
    assert failed(result(finding()), row="E1b") == {"G3"}
    assert failed(result(proven()), row="E1b") == set()
    lab = label()
    del lab["advisories"][ADV]["true_symbols"]
    assert failed(result(proven()), lab) == {"G3"}


def test_g5_is_exact_both_ways():
    assert failed(result(finding()), inventory=[]) == {"G5"}
    assert failed(result(finding()), inventory=[*INV, ("x", None, "unpinned")]) == {"G5"}
    assert failed(result(finding(), packages=[])) == {"G5"}


def test_g7_malicious_list_and_not_a_finding():
    mal = [{"advisory_id": "MAL-1"}]
    none = label(advisories={}, malicious=["MAL-1"])
    assert failed(result(malicious=mal), none) == set()
    assert failed(result(), none) == {"G7"}
    lab = label(malicious=["MAL-1"])
    assert failed(result(finding(aliases=["MAL-1"]), malicious=mal), lab) == {"G7"}


def test_g8_lead_exact_and_first_line(monkeypatch):
    assert failed(result(finding(), lead="x")) == {"G8"}
    assert failed(result(finding()), label(summary_lead="x")) == {"G8"}
    assert failed(result(finding(), lead="x"), label(summary_lead="x")) == set()
    monkeypatch.setattr(ev, "render_text", lambda r: "other\nx\n")
    assert failed(result(finding(), lead="x"), label(summary_lead="x")) == {"G8"}


def test_closure_difference_is_reported_not_gated():
    rep = ev.check_row("E5", label(), result(finding(), closure_complete=False, gaps=[Gap("no_wheel", "lib", "d")]), INV)
    assert rep.failures == {} and len(rep.notes) == 2


def test_gate_results_and_exit_code(monkeypatch, capsys, tmp_path):
    good = ev.check_row("E5", label(), result(finding()), INV)
    bad = ev.check_row("E5", label(), result(proven("lib.core:other")), INV)
    monkeypatch.setattr(ev, "run_lane", lambda lane, cache: ([good], []))
    assert ev.main(["--lane=miniature", "--json", str(tmp_path / "o.json")]) == 0
    assert "overall: PASS" in capsys.readouterr().out
    assert json.loads((tmp_path / "o.json").read_text())["gates"]["G4"]["status"] == "REPORTED"
    monkeypatch.setattr(ev, "run_lane", lambda lane, cache: ([good], ["connect(('x', 1))"]))
    assert ev.main(["--lane=miniature"]) == 1
    assert "overall: FAIL (G6)" in capsys.readouterr().out
    monkeypatch.setattr(ev, "run_lane", lambda lane, cache: ([bad], []))
    assert ev.main(["--lane=real"]) == 1


def test_a_row_that_raises_is_a_failed_row(monkeypatch):
    def boom(*_args):
        raise ValueError("broken")

    monkeypatch.setattr(ev, "run_row", boom)
    reports, _attempts = ev.run_lane("miniature")
    assert len(reports) == len(ev.ROW_ORDER) and all("G2" in r.failures for r in reports)


def test_network_attempts_are_counted_even_when_swallowed():
    before = socket.create_connection
    with ev.network_blocked() as attempts:
        s = socket.socket()
        for call in (lambda: s.connect(("127.0.0.1", 9)), lambda: s.connect_ex(("127.0.0.1", 9)),
                     lambda: socket.create_connection(("127.0.0.1", 9)), lambda: socket.getaddrinfo("example.invalid", 1)):
            try:
                call()
            except ev.NetworkBlocked:
                pass
        s.close()
    assert len(attempts) == 4
    assert socket.create_connection is before


class _Inner:
    def __init__(self, data):
        self.data, self.calls = data, 0

    def download(self, url, dest, *, max_bytes, deadline_seconds):
        self.calls += 1
        Path(dest).write_bytes(self.data)


def _pins(data=b"wheel"):
    url = "https://files.pythonhosted.org/x/lib-1.0-py3-none-any.whl"
    return {"lib==1.0": {"filename": "lib-1.0-py3-none-any.whl", "url": url, "sha256": hashlib.sha256(data).hexdigest()},
            "gone==1.0": {"no_wheel": "sdist only"}}, url


def test_pinned_fetcher_serves_only_pins_and_checks_sha(tmp_path):
    pins, url = _pins()
    inner = _Inner(b"wheel")
    f = ev.PinnedFetcher(pins, tmp_path / "cache", inner)
    assert f.get_json("https://pypi.org/pypi/lib/1.0/json")["urls"][0]["digests"]["sha256"] == pins["lib==1.0"]["sha256"]
    assert f.get_json("https://pypi.org/pypi/gone/1.0/json") == {"urls": []}
    for _ in range(2):
        f.download(url, tmp_path / "w.whl", max_bytes=10, deadline_seconds=1)
    assert inner.calls == 1 and f.errors == []
    with pytest.raises(ev.ScanEvalError):
        f.get_json("https://pypi.org/pypi/other/1.0/json")
    with pytest.raises(ev.ScanEvalError):
        f.download("https://files.pythonhosted.org/other.whl", tmp_path / "w2.whl", max_bytes=10, deadline_seconds=1)
    assert len(f.errors) == 2


def test_pinned_fetcher_rejects_a_wrong_hash_and_caches_nothing(tmp_path):
    pins, url = _pins()
    f = ev.PinnedFetcher(pins, tmp_path / "cache", _Inner(b"tampered"))
    with pytest.raises(ev.ScanEvalError):
        f.download(url, tmp_path / "w.whl", max_bytes=10, deadline_seconds=1)
    assert f.errors and not (tmp_path / "cache").exists()


def test_rows_labels_and_pins_agree():
    pins = json.loads(ev.PINS_FILE.read_text())
    assert set(ev.ROW_ORDER) == set(pins["rows"]) == set(ev.mat.ALL_ROWS)
    assert len(ev.ROW_ORDER) == len(set(ev.ROW_ORDER)) == 21
    keys = {"advisories", "inventory", "closure_complete", "malicious", "summary_lead"}
    for row in ev.ROW_ORDER:
        lab = ev.load_label(row)
        assert keys <= set(lab), row
        for exp in lab["advisories"].values():
            for level in exp["evidence_level"]:
                codes = set(exp["reason_code"]) if "reason_code" in exp else ev.allowed_codes(level)
                assert codes & ev.allowed_codes(level), (row, level)
