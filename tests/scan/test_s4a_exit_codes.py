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


import os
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


def _boom_scan(tmp_path, monkeypatch, exc):
    s = simple_lib_scan(tmp_path)

    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(cli, "run_scan", boom)
    return s


def test_error_with_closed_stderr_exits_2(tmp_path, monkeypatch):
    import io

    s = _boom_scan(tmp_path, monkeypatch, ZeroDivisionError("x"))
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr("sys.stderr", closed)
    assert cli.main(_a(s)) == 2


def test_error_with_no_stderr_exits_2(tmp_path, monkeypatch):
    s = _boom_scan(tmp_path, monkeypatch, ZeroDivisionError("x"))
    monkeypatch.setattr("sys.stderr", None)
    assert cli.main(_a(s)) == 2


def test_progress_with_closed_or_no_stderr_is_silent(monkeypatch):
    import io

    closed = io.StringIO()
    closed.close()
    for bad in (closed, None):
        monkeypatch.setattr("sys.stderr", bad)
        cli._progress("line")


def test_write_stdout_survives_ascii_stdout(monkeypatch):
    import io

    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="ascii")
    monkeypatch.setattr("sys.stdout", out)
    cli._write_stdout("café\n")
    assert raw.getvalue() == b"caf\\xe9\n"


def test_db_update_with_non_ascii_path_exits_0_on_ascii_stdout(tmp_path, monkeypatch):
    import io

    from reachability import osvdb

    path = tmp_path / "café" / "osv-pypi-2026-12-13.zip"
    monkeypatch.setattr(osvdb, "update_snapshot", lambda d: osvdb.SnapshotFile(path, "2026-12-13", "ab" * 32))
    out = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr("sys.stdout", out)
    assert cli.main(["db", "update", "--cache-dir", str(tmp_path)]) == 0


def test_cache_clear_non_ascii_path_exits_0_on_ascii_stdout(tmp_path):
    import subprocess
    import sys

    cache = tmp_path / "café"
    cache.mkdir()
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"),
               PYTHONIOENCODING="ascii", PYTHONUTF8="0", LC_ALL="C")
    p = subprocess.run([sys.executable, "-m", "reachability.cli", "cache", "clear", "--cache-dir", str(cache)],
                       env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_db_update_failure_is_an_expected_error(tmp_path, monkeypatch, capsys):
    from reachability import osvdb

    def fail(d):
        raise osvdb.OsvUpdateError("host evil is not allowed")

    monkeypatch.setattr(osvdb, "update_snapshot", fail)
    assert cli.main(["db", "update", "--cache-dir", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "error: OsvUpdateError: host evil is not allowed" in err
    assert "unexpected" not in err


def test_fail_on_help_does_not_say_exit_0_covers_malicious(capsys):
    assert cli.main(["scan", "--help"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "does not cover malicious" not in out
    assert "any malicious-package entry also gives exit 1" in out
