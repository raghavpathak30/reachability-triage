"""DECISIONS §34 item 1: DEPENDENCY_PIN_FIX (miniature lane, no network)."""

import pytest

from reachability.scan.reasons import ReasonCode, render_message
from reachability.scan.wheel_extract import MAX_METADATA_BYTES
from tests.scan.s1_support import APP_CALLS_F, LIB_OLD, advisory, lib_files, make_scan
from tests.scan.test_s1_target_codes import _run

ADDED = LIB_OLD + "\n\ndef added():\n    pass\n"


def _finding(tmp_path, old_req, new_req, *, old=None, new=None, app=APP_CALLS_F):
    s = make_scan(
        tmp_path, app_files={"main.py": app}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): old or lib_files(), ("lib", "2.0"): new or lib_files()},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib", details="")],
        wheel_meta={("lib", "1.0"): {"metadata_requires": old_req}, ("lib", "2.0"): {"metadata_requires": new_req}},
    )
    res = _run(s)
    (f,) = res.findings
    return f, res


@pytest.mark.parametrize("old_req, new_req", [
    (("dep>=1",), ("dep>=2",)),
    (("dep>=1",), ()),
    (("dep>=1",), ("dep>=1", "other")),
    (("dep>=1",), ('dep>=1; python_version >= "3.9"',)),
])
def test_only_requires_dist_differs_is_pin_fix(tmp_path, old_req, new_req):
    f, _ = _finding(tmp_path, old_req, new_req)
    assert (f.verdict, f.reason_code, f.evidence_level) == ("unknown", "DEPENDENCY_PIN_FIX", "no_target_symbol")
    assert f.targets == [] and f.path is None and f.partial_path is None
    assert f.message == render_message(ReasonCode.DEPENDENCY_PIN_FIX)
    assert f.evidence["why"] == "DEPENDENCY_PIN_FIX" and f.evidence["changed_count"] == 0


def test_pin_fix_differs_from_no_candidate_only_in_code_and_text(tmp_path):
    pin = _finding(tmp_path / "a", ("dep>=1",), ("dep>=2",))[0].to_dict()
    none = _finding(tmp_path / "b", ("dep>=1",), ("dep>=1",))[0].to_dict()
    assert none["reason_code"] == "NO_CANDIDATE"
    assert {k for k in pin if pin[k] != none[k]} == {"reason_code", "message", "evidence"}
    assert {k for k in pin["evidence"] if pin["evidence"][k] != none["evidence"][k]} == {"why"}


def test_py_changed_without_targets_stays_no_candidate(tmp_path):
    f, _ = _finding(tmp_path, ("dep>=1",), ("dep>=2",), new=lib_files(ADDED))
    assert f.reason_code == "NO_CANDIDATE" and f.targets == []


def test_non_python_change_plus_requires_dist_change_stays_native_only(tmp_path):
    f, _ = _finding(tmp_path, ("dep>=1",), ("dep>=2",),
                    old=lib_files(extra={"lib/_n.so": b"old"}), new=lib_files(extra={"lib/_n.so": b"new"}))
    assert f.reason_code == "NATIVE_ONLY_CHANGE"


@pytest.mark.parametrize("big", ["installed", "fixed"])
def test_skipped_metadata_stays_no_candidate(tmp_path, big):
    huge = ("a" * MAX_METADATA_BYTES,)
    f, res = _finding(tmp_path, huge if big == "installed" else ("dep>=1",), huge if big == "fixed" else ("dep>=2",))
    assert any(g.kind == "metadata_skipped" for g in res.gaps)
    assert f.reason_code == "NO_CANDIDATE"


def test_entry_points_alone_do_not_count_as_metadata_read(tmp_path):
    from reachability.scan.distmeta import read_dist_meta, requires_changed

    for name in ("a", "b"):
        (tmp_path / name / "lib-1.0.dist-info").mkdir(parents=True)
    (tmp_path / "a/lib-1.0.dist-info/METADATA").write_text("Name: lib\nRequires-Dist: dep>=1\n")
    (tmp_path / "b/lib-1.0.dist-info/entry_points.txt").write_text("[console_scripts]\nx = lib:main\n")
    a, b = read_dist_meta(tmp_path / "a"), read_dist_meta(tmp_path / "b")
    assert b.found and not b.metadata_read
    assert requires_changed(a, b) is False and requires_changed(b, a) is False


@pytest.mark.parametrize("old_req, new_req", [
    (("dep>=1,<3", "other"), ("other", "dep<3,>=1")),
    (("Some_Dep >= 1",), ("some-dep>=1",)),
    (('dep>=1; python_version>="3.9"',), ("dep >=1 ;  python_version >= '3.9'",)),
])
def test_reordered_or_respaced_requirements_are_not_a_pin_fix(tmp_path, old_req, new_req):
    assert _finding(tmp_path, old_req, new_req)[0].reason_code == "NO_CANDIDATE"


@pytest.mark.parametrize("old_req, new_req", [(("!!bad??",), ("dep>=2",)), (("dep>=1",), ("dep>=2", "!!bad??"))])
def test_unparsable_requirement_stays_no_candidate(tmp_path, old_req, new_req):
    assert _finding(tmp_path, old_req, new_req)[0].reason_code == "NO_CANDIDATE"


def test_level2_still_wins_over_pin_fix(tmp_path):
    f, _ = _finding(tmp_path, ("dep>=1",), ("dep>=2",), app="x = 1\n")
    assert (f.reason_code, f.evidence_level) == ("NOT_IMPORTED_BY_APP_CODE", "package_installed_not_imported")
