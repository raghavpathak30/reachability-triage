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
    assert set(f.evidence) == {"closure_complete", "closure_gaps", "depended_on_by", "dist_entry_points",
                               "possible_unseen_importers", "dependency_graph"}  # the last two: §34 item 2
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


def _bridge_scan(tmp_path):
    """app -> ybridge -> lib: only lib has an advisory; ybridge is the middle hop."""
    return make_scan(
        tmp_path,
        app_files={"main.py": "from ybridge import run\n\n\ndef main():\n    return run(1)\n\n\nif __name__ == '__main__':\n    main()\n"},
        pins={"lib": "1.0", "ybridge": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW),
                ("ybridge", "1.0"): {"ybridge/__init__.py": "from lib.core import f\n\n\ndef run(x):\n    return f(x)\n"}},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )


def test_path_through_module_outside_closure_is_not_demoted(tmp_path, monkeypatch):
    s = _bridge_scan(tmp_path)
    base = _run(s).findings[0]
    assert base.verdict == "reachable" and base.evidence_level == "path_proven"
    real = pl.compute_closure

    def forced_miss(combined):
        c = real(combined)
        for m in [m for m in c.modules if m.startswith(("lib", "ybridge"))]:
            del c.modules[m]  # Y (ybridge) and X (lib) both outside C(A)
        return c

    monkeypatch.setattr(pl, "compute_closure", forced_miss)
    res = _run(s)
    (f,) = res.findings
    assert f.evidence_level == "path_proven" and f.verdict == "reachable"
    assert [e.to_dict() for e in f.path] == [e.to_dict() for e in base.path]
    assert res.stats["closure_path_mismatch"] >= 1


def test_level3_message_names_a_module_in_closure(tmp_path):
    app = "import lib\n\n\ndef main():\n    return 1\n\n\nif __name__ == '__main__':\n    main()\n"
    s = _scan(tmp_path, {("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)}, app=app)
    (f,) = _run(s).findings
    assert (f.reason_code, f.evidence_level) == ("NO_PATH_FOUND", "module_imported_by_app")
    assert "lib.core" not in f.evidence["target_modules_in_closure"]  # only the package `lib` is imported
    assert "imports `lib`," in f.message and "imports `lib.core`" not in f.message


def _scan_budget_scan(tmp_path):
    app = "from lib.core import f\n\n\ndef helper():\n    return f(1)\n"  # edge exists, no entrypoint reaches it
    return _scan(tmp_path, {("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)}, app=app)


def test_scan_budget_with_targets_is_level3(tmp_path):
    res = run_scan(*(lambda s: (s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"])))(
        _scan_budget_scan(tmp_path)), max_advisories=0)
    (f,) = res.findings
    assert f.reason_code == "SCAN_BUDGET" and f.targets and f.evidence_level == "module_imported_by_app"


def test_scan_budget_without_targets_is_level4(tmp_path):
    s = _scan_budget_scan(tmp_path)
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), analysis_seconds=-1.0)
    (f,) = res.findings
    assert f.reason_code == "SCAN_BUDGET" and not f.targets and f.evidence_level == "no_target_symbol"


def test_scan_budget_with_targets_but_no_module_in_closure_is_level4(tmp_path, monkeypatch):
    real = pl.compute_closure

    def forced_miss(combined):
        c = real(combined)
        for m in [m for m in c.modules if m.startswith("lib")]:
            del c.modules[m]
        return c

    monkeypatch.setattr(pl, "compute_closure", forced_miss)
    s = _scan_budget_scan(tmp_path)
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), max_advisories=0)
    (f,) = res.findings
    assert f.reason_code == "SCAN_BUDGET" and f.targets and f.evidence_level == "no_target_symbol"
    assert f.evidence["import_chain"] is None


def test_bisection_dropped_dist_is_not_level2(tmp_path, monkeypatch):
    from reachability.scan import combined as cmb

    real = cmb.build_repo_index

    def fake(root):
        if (root / "lib").exists():
            raise cmb.IndexBuildError("L1 failed")
        return real(root)

    monkeypatch.setattr(cmb, "build_repo_index", fake)
    s = _scan(tmp_path, {("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW)}, app=NOT_IMPORTED_APP)
    res = _run(s)
    (f,) = res.findings
    assert any(g.kind == "dist_error" and g.dist == "lib" for g in res.gaps)
    assert f.reason_code != "NOT_IMPORTED_BY_APP_CODE" and f.evidence_level == "no_target_symbol"


def test_unimported_dist_calling_another_unimported_dist_is_still_level2(tmp_path):
    s = make_scan(
        tmp_path, app_files={"main.py": NOT_IMPORTED_APP}, pins={"lib": "1.0", "bcaller": "1.0"},
        wheels={("lib", "1.0"): lib_files(LIB_OLD), ("lib", "2.0"): lib_files(LIB_NEW),
                ("bcaller", "1.0"): {"bcaller/__init__.py": "from lib.core import f\n\n\ndef g():\n    return f(1)\n"}},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )
    res = _run(s)
    (f,) = res.findings
    assert f.evidence_level == "package_installed_not_imported" and res.stats["closure_path_mismatch"] == 0
