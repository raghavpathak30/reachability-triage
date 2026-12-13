import dataclasses

from reachability.scan.render import render_json, render_text
from tests.scan.s1_support import advisory, lib_files, make_scan, simple_lib_scan
from tests.scan.test_s1_target_codes import _run


def test_lead_is_line_0_when_present(tmp_path):
    res = dataclasses.replace(_run(simple_lib_scan(tmp_path)), lead="LEAD LINE")
    assert render_text(res).splitlines()[0] == "LEAD LINE"


def test_advisories_as_of_line(tmp_path):
    res = _run(simple_lib_scan(tmp_path))
    assert f"advisories as of {res.snapshot_date}" in render_text(res).splitlines()


def test_group_counts_present(tmp_path):
    lines = render_text(_run(simple_lib_scan(tmp_path))).splitlines()
    groups = [l for l in lines if l.startswith("group ")]
    assert [l.split()[1] for l in groups] == ["1", "2", "3", "4", "5", "6"]
    assert all(l.rsplit(": ", 1)[1].isdigit() for l in groups)


def test_closure_line_last(tmp_path):
    out = render_text(_run(simple_lib_scan(tmp_path))).splitlines()
    assert out[-1] in ("closure complete",) or out[-1].startswith("closure incomplete: ")
