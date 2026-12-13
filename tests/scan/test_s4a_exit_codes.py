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
