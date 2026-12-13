import json

from reachability.scan.render import render_json, render_text, to_json_dict
from tests.scan.s1_support import advisory, lib_files, make_scan, simple_lib_scan
from tests.scan.test_s1_target_codes import _run


def test_json_has_evidence_message_and_closure_evaluated_true(tmp_path):
    res = _run(simple_lib_scan(tmp_path))
    d = json.loads(render_json(res))
    assert d["import_closure_evaluated"] is True and d["closure_gaps"] == 0 and d["closure_complete"] is True
    assert all(f["evidence"] is not None and f["message"] for f in d["findings"])
    assert d["schema_version"] == "0"


def _incomplete(tmp_path):
    return _run(make_scan(
        tmp_path, app_files={"main.py": "x = 1\n", "bad.py": "def (:\n"}, pins={"lib": "1.0"},
        wheels={("lib", "1.0"): lib_files(), ("lib", "2.0"): lib_files()}, advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")]))


def test_text_prints_levels_then_reasons_then_closure_line(tmp_path):
    out = render_text(_incomplete(tmp_path))
    lines = out.splitlines()
    i_level = lines.index("evidence levels:")
    i_reason = next(i for i, l in enumerate(lines) if l.startswith("unknown:"))
    assert i_level < i_reason < len(lines) - 1
    assert "  package_installed_not_imported: 1" in lines and "  NOT_IMPORTED_BY_APP_CODE: 1" in lines
    assert lines[-1] == "closure incomplete: 1 gaps (see --format json)"


def test_text_closure_complete_line_and_no_not_evaluated_line(tmp_path):
    out = render_text(_run(simple_lib_scan(tmp_path)))
    assert out.splitlines()[-1] == "closure complete" and "not evaluated" not in out
