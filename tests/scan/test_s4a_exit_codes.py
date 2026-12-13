from reachability import cli
from tests.scan.s1_support import mat


def _args(r, *extra):
    return ["scan", str(r["app"]), "--snapshot", str(r["snapshot"]), "--snapshot-sha256", r["sha256"],
            "--wheel-dir", str(r["wheels"]), "--format", "json", *extra]


def test_reachable_finding_exits_1(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    assert cli.main(_args(r)) == 1
    assert capsys.readouterr().out


def test_fail_on_never_exits_0(tmp_path):
    r = mat.materialize_e1b(tmp_path)
    assert cli.main(_args(r, "--fail-on", "never")) == 0


def test_unknown_only_exits_0(tmp_path):
    r = mat.materialize_e1(tmp_path)  # E1: no confident path, only unknown findings
    assert cli.main(_args(r)) == 0


import json
from pathlib import Path

import pytest

from tests.scan.s1_support import advisory, lib_files, make_scan, simple_lib_scan

MAL = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "app_scan" / "advisories" / "MAL-2023-10.json").read_text())


def _mal_scan(tmp_path):
    return make_scan(tmp_path, app_files={"main.py": "x = 1\n"}, pins={"security-util-py": "0.0.6"}, advisories=[MAL])


def _a(s, *extra):
    return ["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
            "--wheel-dir", str(s["wheels"]), "--format", "json", *extra]


def test_reachable_or_tests_matches_tests_only_finding(tmp_path, monkeypatch):
    s = simple_lib_scan(tmp_path, app_files={"test_x.py": "from lib.core import f\n\n\ndef test_f():\n    f(1)\n"})
    assert cli.main(_a(s, "--fail-on", "reachable-or-tests")) == 1
    assert cli.main(_a(s)) == 0


def test_reachable_does_not_match_tests_only_finding(tmp_path, capsys):
    s = simple_lib_scan(tmp_path, app_files={"test_x.py": "from lib.core import f\n\n\ndef test_f():\n    f(1)\n"})
    assert cli.main(_a(s, "--fail-on", "reachable")) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["findings"][0]["verdict"] == "reachable_only_from_tests"


def test_budget_cut_exits_0(tmp_path, monkeypatch, capsys):
    s = simple_lib_scan(tmp_path, app_files={"main.py": "import lib.core\n"})
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: real(*a, max_advisories=0, **k))
    assert cli.main(_a(s)) == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["reason_code"] == "SCAN_BUDGET"


def test_gap_closure_incomplete_exits_0(tmp_path, capsys):
    s = make_scan(tmp_path, app_files={"main.py": "x = 1\n", "bad.py": "def (:\n"}, pins={"lib": "1.0"},
                  wheels={("lib", "1.0"): lib_files(), ("lib", "2.0"): lib_files()},
                  advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")])
    assert cli.main(_a(s)) == 0
    assert json.loads(capsys.readouterr().out)["closure_complete"] is False


def test_malicious_without_findings_exits_1_by_default(tmp_path, capsys):
    assert cli.main(_a(_mal_scan(tmp_path))) == 1
    d = json.loads(capsys.readouterr().out)
    assert d["findings"] == [] and d["malicious"]


def test_malicious_without_findings_exits_1_with_reachable_or_tests(tmp_path):
    assert cli.main(_a(_mal_scan(tmp_path), "--fail-on", "reachable-or-tests")) == 1


def test_malicious_exits_0_with_never(tmp_path):
    assert cli.main(_a(_mal_scan(tmp_path), "--fail-on", "never")) == 0


def test_input_size_error_exits_2(tmp_path, monkeypatch):
    from reachability.scan import combined as comb

    s = simple_lib_scan(tmp_path)
    monkeypatch.setattr(comb, "MAX_APP_FILES", 1)
    assert cli.main(_a(s)) == 2


def test_argparse_error_exits_2(capsys):
    assert cli.main(["scan"]) == 2
    assert cli.main(["scan", "x", "--fail-on", "sometimes"]) == 2
    assert cli.main([]) == 2


def test_unexpected_exception_exits_2(tmp_path, monkeypatch, capsys):
    s = simple_lib_scan(tmp_path)

    def boom(*a, **k):
        raise ZeroDivisionError("x")

    monkeypatch.setattr(cli, "run_scan", boom)
    assert cli.main(_a(s)) == 2


def test_help_exits_0(capsys):
    assert cli.main(["--help"]) == 0
    assert "usage:" in capsys.readouterr().out


def test_help_states_malicious_rule(capsys):
    assert cli.main(["scan", "--help"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "malicious" in out and "exit 1" in out
