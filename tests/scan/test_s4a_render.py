import dataclasses
import json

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


from reachability.scan.models import Finding, PathEdge
from reachability.scan.render import to_json_dict

EDGE = PathEdge("app/main.py", 7, "app.main:main", "lib.core:f")


def _f(adv, dist, verdict="unknown", level="module_imported_by_app", code="NO_PATH_FOUND", path=None, partial=None):
    return Finding(
        advisory_id=adv, aliases=[], dist=dist, version="1.0", fixed_in="2.0", verdict=verdict,
        evidence_level=level, reason_code=code, path=path, partial_path=partial,
        evidence={"possible_unseen_importers": None} if level == "package_installed_not_imported" else {},
        message="m",
    )


def _result(tmp_path, findings):
    base = _run(simple_lib_scan(tmp_path))
    return dataclasses.replace(base, findings=findings, lead=None)


def _mixed(tmp_path):
    fs = [
        _f("G-6", "d6", level="package_installed_not_imported", code="NOT_IMPORTED_BY_APP_CODE"),
        _f("G-5", "d5", level="no_target_symbol", code="NO_CANDIDATE"),
        _f("G-4c", "d4", code="OPAQUE_CALL"),
        _f("G-4b", "d4", code="LOW_CONFIDENCE_PATH"),
        _f("G-4a", "d4", code="LOW_CONFIDENCE_PATH"),
        _f("G-4d", "d4", code="NAME_ESCAPE"),
        _f("G-4e", "d4", code="NO_PATH_FOUND"),
        _f("G-3", "d3", code="PATH_TO_UNCONFIRMED_TARGET", partial=[EDGE]),
        _f("G-2", "d2", verdict="reachable_only_from_tests", level="path_proven", code=None, path=[EDGE]),
        _f("G-1", "d1", verdict="reachable", level="path_proven", code=None, path=[EDGE]),
    ]
    return _result(tmp_path, fs)


def test_groups_1_to_3_listed_in_full(tmp_path):
    out = render_text(_mixed(tmp_path))
    for adv in ("G-1 d1", "G-2 d2", "G-3 d3"):
        assert adv in out
    lines = out.splitlines()
    i = next(n for n, l in enumerate(lines) if l.startswith("G-1 d1"))
    assert lines[i + 1] == "  app/main.py:7 app.main:main -> lib.core:f" and lines[i + 2] == "  fix: upgrade d1 1.0 -> 2.0"
    j = next(n for n, l in enumerate(lines) if l.startswith("G-3 d3"))
    assert lines[j + 1].startswith("  app/main.py:7") and lines[j + 2] == "  fix: upgrade d3 1.0 -> 2.0"
    assert [l.split()[0] for l in lines if l.startswith("G-")] == ["G-1", "G-2", "G-3"]


def test_group_3_never_labelled_reachable(tmp_path):
    lines = render_text(_mixed(tmp_path)).splitlines()
    head = next(l for l in lines if l.startswith("G-3 d3"))
    assert head == "G-3 d3 1.0: unknown (PATH_TO_UNCONFIRMED_TARGET)" and "reachable" not in head


def test_groups_4_to_6_one_line_with_top_three_reasons(tmp_path):
    lines = render_text(_mixed(tmp_path)).splitlines()
    g4 = next(l for l in lines if l.startswith("group 4 "))
    assert g4 == "group 4 module imported by app: 5 (LOW_CONFIDENCE_PATH 2, NAME_ESCAPE 1, NO_PATH_FOUND 1)"
    assert next(l for l in lines if l.startswith("group 5 ")) == "group 5 no target symbol: 1 (NO_CANDIDATE 1)"
    assert next(l for l in lines if l.startswith("group 6 ")).endswith("1 (NOT_IMPORTED_BY_APP_CODE 1)")
    assert next(l for l in lines if l.startswith("group 1 ")) == "group 1 reachable: 1"


def test_reason_ties_by_code(tmp_path):
    fs = [_f(f"G-{c}", "d", code=c) for c in ("OPAQUE_CALL", "NAME_ESCAPE", "NO_PATH_FOUND", "LOW_CONFIDENCE_PATH")]
    g4 = next(l for l in render_text(_result(tmp_path, fs)).splitlines() if l.startswith("group 4 "))
    assert g4.endswith("(LOW_CONFIDENCE_PATH 1, NAME_ESCAPE 1, NO_PATH_FOUND 1)")


def test_default_text_omits_group_4_to_6_findings(tmp_path):
    out = render_text(_mixed(tmp_path))
    for adv in ("G-4a", "G-4b", "G-4c", "G-5", "G-6"):
        assert adv not in out


def test_all_lists_every_finding_in_rank_order(tmp_path):
    res = _mixed(tmp_path)
    out = render_text(res, show_all=True).splitlines()
    others = [l.split()[0] for l in out if l.startswith("  G-")]
    assert others == [f["advisory_id"] for f in to_json_dict(res)["findings"] if f["advisory_id"] not in ("G-1", "G-2", "G-3")]
    assert len(others) == 7


def test_all_order_matches_json(tmp_path):
    res = _mixed(tmp_path)
    ids = [f["advisory_id"] for f in to_json_dict(res)["findings"]]
    listed = [l.split()[0] for l in render_text(res, show_all=True).splitlines() if l.lstrip().startswith("G-") and not l.startswith("  fix")]
    listed = [x for x in listed if x.startswith("G-")]
    assert listed == ids


def test_all_does_not_change_json(tmp_path):
    from reachability import cli
    from tests.scan.s1_support import mat

    r = mat.materialize_e1b(tmp_path)
    a = ["scan", str(r["app"]), "--snapshot", str(r["snapshot"]), "--snapshot-sha256", r["sha256"],
         "--wheel-dir", str(r["wheels"]), "--format", "json", "--fail-on", "never"]
    import io
    import contextlib

    def run(extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert cli.main(a + extra) == 0
        d = json.loads(buf.getvalue())
        d.pop("timings"), d["stats"].pop("analysis_seconds", None)
        return {k: v for k, v in d.items() if k not in ("stats",)}

    assert run([]) == run(["--all"])


def test_no_not_reachable_in_output(tmp_path):
    res = _mixed(tmp_path)
    assert "not_reachable" not in render_text(res, show_all=True) + render_json(res)


def test_scan_output_independent_of_requirements_order(tmp_path, capsys):
    from reachability import cli
    from tests.scan.s1_support import APP_CALLS_F, make_scan
    from tests.scan.test_s4a_verbose import _strip_times

    pins = {"lib": "1.0", "evil": "1.0", "evil2": "2.0", "ghost": "1.0", "ghost2": "3.0", "plain": "1.0"}
    advs = [advisory("GHSA-aaaa-bbbb-cccc", "lib"), advisory("MAL-2026-1", "evil"),
            advisory("MAL-2026-2", "evil2"), advisory("GHSA-gggg-gggg-gggg", "ghost"),
            advisory("GHSA-hhhh-hhhh-hhhh", "ghost2", fixed="4.0")]
    s = make_scan(
        tmp_path, app_files={"main.py": APP_CALLS_F}, pins=pins, advisories=advs,
        wheels={("lib", "1.0"): lib_files(), ("lib", "2.0"): lib_files()},
    )
    req = s["app"] / "requirements.txt"

    def run(order, fmt):
        req.write_text("".join(f"{d}=={pins[d]}\n" for d in order))
        cli.main(["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
                  "--wheel-dir", str(s["wheels"]), "--format", fmt, "--fail-on", "never"])
        return capsys.readouterr().out

    fwd, rev = list(pins), list(reversed(pins))
    a, b = json.loads(run(fwd, "json")), json.loads(run(rev, "json"))
    assert a["malicious"] and sum(1 for g in a["gaps"]) >= 2
    assert _strip_times(a) == _strip_times(b)
    assert run(fwd, "text") == run(rev, "text")
