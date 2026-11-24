import dataclasses

import pytest

from reachability.scan import pipeline as pl
from reachability.scan.fetch import LocalDirFetcher
from reachability.scan.models import CLOSURE_GAP_KINDS, Gap, closure_gaps
from reachability.scan.pipeline import run_scan
from reachability.scan.reasons import ALLOWED_LEVELS, ReasonCode
from tests.scan.s1_support import APP_CALLS_F, LIB_NEW, LIB_OLD, advisory, lib_files, make_scan
from tests.scan.test_s1_target_codes import _run, _scan

NOT_IMPORTED_APP = "x = 1\n"


def _unimported(tmp_path, **kw):
    return make_scan(
        tmp_path, app_files={"main.py": NOT_IMPORTED_APP}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")], **kw,
    )


def test_unimported_dist_is_level2_not_imported_code(tmp_path):
    (f,) = _run(_unimported(tmp_path)).findings
    assert (f.verdict, f.evidence_level, f.reason_code) == (
        "unknown", "package_installed_not_imported", "NOT_IMPORTED_BY_APP_CODE")
    assert set(f.evidence) == {"closure_complete", "closure_gaps", "depended_on_by", "dist_entry_points"}
    assert f.path is None and f.partial_path is None
    assert "does not import `lib`" in f.message


def test_level2_evidence_lists_depended_on_by_and_entry_points(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": "import host\n"}, pins={"lib": "1.0", "host": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW),
                ("host", "1.0"): {"host/__init__.py": ""}},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
        wheel_meta={("host", "1.0"): {"metadata_requires": ('lib; extra == "standard"',),
                                      "entry_points": {"console_scripts": {"hostd": "host:main"}}}},
    )
    (f,) = _run(s).findings
    assert f.evidence_level == "package_installed_not_imported"
    assert f.evidence["depended_on_by"] == ["host"]
    assert f.evidence["dist_entry_points"] == ["host:console_scripts:hostd"]


def test_metadata_malformed_lines_stat(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": NOT_IMPORTED_APP}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
        wheel_meta={("lib", "1.0"): {"metadata_requires": ("!!bad??",), "entry_points": {"console_scripts": {"x": "y"}}}},
    )
    assert _run(s).stats["metadata_malformed_lines"] == 1


def test_dist_with_inbound_edge_from_closure_is_not_demoted(tmp_path, monkeypatch):
    s = simple_scan = make_scan(
        tmp_path, app_files={"main.py": APP_CALLS_F}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )
    baseline = _run(s).findings[0]
    real = pl.compute_closure

    def forced_miss(combined):
        c = real(combined)
        for m in [m for m in c.modules if m.startswith("lib")]:
            del c.modules[m]
        return c

    monkeypatch.setattr(pl, "compute_closure", forced_miss)
    res = _run(simple_scan)
    (f,) = res.findings
    assert f.verdict == baseline.verdict == "reachable" and f.evidence_level == "path_proven"
    assert [e.to_dict() for e in f.path] == [e.to_dict() for e in baseline.path]
    assert res.stats["closure_path_mismatch"] == 1


def test_closure_path_mismatch_zero_on_normal_scan(tmp_path):
    assert _run(_unimported(tmp_path)).stats["closure_path_mismatch"] == 0
    assert _run(simple_lib(tmp_path / "b")).stats["closure_path_mismatch"] == 0


def simple_lib(tmp_path):
    from tests.scan.s1_support import simple_lib_scan

    return simple_lib_scan(tmp_path)


def test_fetched_dist_with_zero_modules_is_not_level2(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": NOT_IMPORTED_APP}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): {"lib/data.txt": "x"}, ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )
    (f,) = _run(s).findings
    assert f.reason_code != "NOT_IMPORTED_BY_APP_CODE" and f.evidence_level == "no_target_symbol"


def test_no_wheel_is_level4_not_level2(tmp_path):
    s = _scan(tmp_path, {("lib", "2.0"): lib_files(LIB_NEW)}, app=NOT_IMPORTED_APP)
    (f,) = _run(s).findings
    assert (f.reason_code, f.evidence_level) == ("NO_WHEEL", "no_target_symbol")
    assert f.evidence["import_chain"] is None and f.evidence["why"] == "NO_WHEEL"
    assert "`lib==1.0` has no wheel" in f.message


def test_no_fix_version_in_closure_is_level4(tmp_path):
    s = _scan(tmp_path, {("lib", "1.0"): lib_files()}, adv=advisory("GHSA-aaaa-bbbb-cccc", "lib", fixed=None))
    (f,) = _run(s).findings
    assert (f.reason_code, f.evidence_level) == ("NO_FIX_VERSION", "no_target_symbol")
    assert f.evidence["import_chain"] and f.evidence["import_chain"][0]["module"] == "lib"


def test_no_fix_version_outside_closure_is_level2(tmp_path):
    s = _scan(tmp_path, {("lib", "1.0"): lib_files()}, adv=advisory("GHSA-aaaa-bbbb-cccc", "lib", fixed=None),
              app=NOT_IMPORTED_APP)
    assert _run(s).findings[0].evidence_level == "package_installed_not_imported"


def test_native_only_change_is_level4(tmp_path):
    s = _scan(tmp_path, {("lib", "1.0"): lib_files(LIB_OLD, {"lib/_n.so": b"a"}),
                         ("lib", "2.0"): lib_files(LIB_OLD, {"lib/_n.so": b"b"})})
    (f,) = _run(s).findings
    assert (f.reason_code, f.evidence_level) == ("NATIVE_ONLY_CHANGE", "no_target_symbol")


def test_no_wheel_for_fix_is_level4(tmp_path):
    (f,) = _run(_scan(tmp_path, {("lib", "1.0"): lib_files()})).findings
    assert (f.reason_code, f.evidence_level) == ("NO_WHEEL_FOR_FIX", "no_target_symbol")


def test_no_candidate_is_level4(tmp_path):
    (f,) = _run(_scan(tmp_path, {("lib", "1.0"): lib_files(), ("lib", "2.0"): lib_files()})).findings
    assert (f.reason_code, f.evidence_level) == ("NO_CANDIDATE", "no_target_symbol")


def test_named_and_changed_counts_from_step(tmp_path):
    adv = advisory("GHSA-aaaa-bbbb-cccc", "lib", details="The function `zzz()` is vulnerable.")
    s = _scan(tmp_path, {("lib", "1.0"): lib_files(LIB_OLD),
                         ("lib", "2.0"): lib_files(LIB_OLD + "\n\ndef added():\n    pass\n")}, adv=adv)
    (f,) = _run(s).findings
    assert f.reason_code == "NO_CANDIDATE" and f.evidence_level == "no_target_symbol"
    assert (f.evidence["named_count"], f.evidence["changed_count"]) == (0, 0)


def test_counts_are_null_when_not_computed(tmp_path):
    s = _scan(tmp_path, {("lib", "1.0"): lib_files()}, adv=advisory("GHSA-aaaa-bbbb-cccc", "lib", fixed=None))
    (f,) = _run(s).findings
    assert (f.evidence["named_count"], f.evidence["changed_count"]) == (None, None)


def test_unconfirmed_target_is_level3_with_import_chain(tmp_path):
    from tests.scan.test_s15_verdict_rule import _run as vr_run, _scan as vr_scan

    (f,) = vr_run(vr_scan(tmp_path, "The fix lives somewhere else entirely.")).findings
    assert (f.reason_code, f.evidence_level) == ("PATH_TO_UNCONFIRMED_TARGET", "module_imported_by_app")
    ev = f.evidence
    assert ev["engine_reason_code"] == "PATH_TO_UNCONFIRMED_TARGET" and ev["partial_path"]
    assert ev["import_chain"] and ev["import_chain"][0]["module"].startswith("lib")
    assert "lib.core" in ev["target_modules_in_closure"]
    assert "Your code calls `lib.core:f`" in f.message


def test_path_proven_evidence_start_point_and_target(tmp_path):
    (f,) = _run(simple_lib(tmp_path)).findings
    assert f.evidence_level == "path_proven"
    assert f.evidence["start_point"] == f.path[0].caller
    assert f.evidence["target"]["node_id"] == f.path[-1].callee
    assert f.message.startswith("Your code calls `lib.core:f`")


def test_every_finding_has_exactly_one_level_allowed_for_its_reason(tmp_path):
    for i, s in enumerate([simple_lib(tmp_path / "a"), _unimported(tmp_path / "b")]):
        for f in _run(s).findings:
            assert f.message
            if f.reason_code is None:
                assert f.evidence_level == "path_proven"
            else:
                assert f.evidence_level in {lv.value for lv in ALLOWED_LEVELS[ReasonCode(f.reason_code)]}
                assert f.evidence is not None


@pytest.mark.parametrize("kind", sorted(CLOSURE_GAP_KINDS))
def test_each_closure_gap_kind_clears_closure_complete(kind):
    assert closure_gaps([Gap(kind, None, "x")]) == 1


@pytest.mark.parametrize("kind", ["link_error", "fix_commit_unavailable", "metadata_skipped"])
def test_non_closure_gap_kinds_do_not_clear_closure_complete(kind):
    assert closure_gaps([Gap(kind, None, "x")]) == 0


def test_level2_evidence_carries_final_closure_gaps(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": NOT_IMPORTED_APP, "bad.py": "def (:\n"}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )
    res = _run(s)
    (f,) = res.findings
    assert res.closure_complete is False and res.closure_gaps == 1
    assert f.evidence["closure_complete"] is False and f.evidence["closure_gaps"] == 1
    assert f.message.endswith("so an import may have been missed.")
    assert "could not be analysed (see gaps)" in f.message


def test_over_cap_metadata_is_skipped_and_finding_unchanged(tmp_path):
    from reachability.scan.wheel_extract import MAX_METADATA_BYTES

    s = _unimported(tmp_path)
    base = _run(s).findings[0]
    mat_dir = tmp_path / "big"
    big = make_scan(
        mat_dir, app_files={"main.py": NOT_IMPORTED_APP}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
        wheel_meta={("lib", "1.0"): {"metadata_requires": ("a" * (MAX_METADATA_BYTES),)}},
    )
    res = _run(big)
    (f,) = res.findings
    assert any(g.kind == "metadata_skipped" and g.dist == "lib" for g in res.gaps)
    assert res.closure_complete is True  # metadata_skipped is not a closure gap
    assert (f.reason_code, f.evidence_level) == (base.reason_code, base.evidence_level)
    assert f.evidence["depended_on_by"] is None and f.evidence["metadata_unavailable"] == "metadata_skipped"
