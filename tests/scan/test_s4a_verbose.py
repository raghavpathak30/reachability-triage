import json
import sys

from reachability import cli
from reachability.scan.fetch import LocalDirFetcher
from reachability.scan.pipeline import run_scan
from tests.scan.s1_support import simple_lib_scan


def _args(s, fmt, *extra):
    return ["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
            "--wheel-dir", str(s["wheels"]), "--format", fmt, "--fail-on", "never", *extra]


def _strip_times(d):
    if isinstance(d, dict):
        return {k: _strip_times(v) for k, v in d.items() if "seconds" not in k and k != "timings"}
    if isinstance(d, list):
        return [_strip_times(v) for v in d]
    return d


def test_verbose_writes_nothing_extra_to_stdout(tmp_path, capsys):
    s = simple_lib_scan(tmp_path)
    cli.main(_args(s, "text"))
    plain = capsys.readouterr()
    cli.main(_args(s, "text", "--verbose"))
    verbose = capsys.readouterr()
    assert plain.out == verbose.out and plain.err == "" and verbose.err != ""
    cli.main(_args(s, "json"))
    a = json.loads(capsys.readouterr().out)
    cli.main(_args(s, "json", "--verbose"))
    b = json.loads(capsys.readouterr().out)
    assert _strip_times(a) == _strip_times(b)


def test_verbose_progress_on_stderr(tmp_path, capsys):
    s = simple_lib_scan(tmp_path)
    cli.main(_args(s, "text", "--verbose"))
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("snapshot loaded") and lines[-1] == "done"
    for stage in ("inventory built", "fetching 1 installed wheels", "fetching first-fixed wheels",
                  "fetching fix-commit diffs", "building combined index", "computing import closure",
                  "analysing advisories"):
        assert stage in lines


def test_progress_lines_are_control_stripped(tmp_path, monkeypatch, capsys):
    from reachability.scan.inventory import ScanError

    def fake(*a, progress=None, **k):
        progress("fetching ev\x1b[2Jil\x85 dist")
        raise ScanError("stop")

    monkeypatch.setattr(cli, "run_scan", fake)
    s = simple_lib_scan(tmp_path)
    cli.main(_args(s, "text", "--verbose"))
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x85" not in err and err.startswith("fetching ev")


def test_closed_stderr_does_not_fail_scan(tmp_path, monkeypatch, capsys):
    s = simple_lib_scan(tmp_path)

    class Dead:
        def write(self, text):
            raise BrokenPipeError("gone")

        def flush(self):
            raise BrokenPipeError("gone")

    cli.main(_args(s, "text"))
    expected = capsys.readouterr().out
    monkeypatch.setattr(sys, "stderr", Dead())
    assert cli.main(_args(s, "text", "--verbose")) == 0
    assert capsys.readouterr().out == expected


def test_library_without_progress_writes_nothing(tmp_path, capsys):
    s = simple_lib_scan(tmp_path)
    run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]))
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""
