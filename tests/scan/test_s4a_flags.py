import pytest

from reachability import cli
from reachability.scan import pipeline as pl
from reachability.scan.fetch import FetchBudget, LocalDirFetcher
from reachability.scan.pipeline import run_scan
from tests.scan.s1_support import simple_lib_scan
from tests.scan.test_s2b_unseen_importers import HUB, TOK, _one, _scan


def _args(s, *extra):
    return ["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
            "--wheel-dir", str(s["wheels"]), "--format", "json", "--fail-on", "never", *extra]


@pytest.mark.parametrize("value", ["0", "-1", "x", "1.5"])
def test_max_deps_invalid_rejected(tmp_path, capsys, value):
    assert cli.main(["scan", str(tmp_path), "--max-deps", value]) == 2
    assert "--max-deps" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "-inf", "x"])
def test_timeout_invalid_rejected(tmp_path, capsys, value):
    assert cli.main(["scan", str(tmp_path), "--timeout", value]) == 2
    assert "--timeout" in capsys.readouterr().err


def test_timeout_help_says_analysis_only(capsys):
    cli.main(["scan", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "analysis" in out and "not downloads" in out


def test_max_deps_caps_fetch(tmp_path):
    s = _scan(tmp_path, wheels={"hub": HUB, "tok": TOK})
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), max_deps=1)
    assert any(g.kind == "budget" for g in res.gaps)
    assert res.stats["max_deps"] == 1


def test_defaults_recorded_in_stats(tmp_path):
    s = simple_lib_scan(tmp_path)
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]))
    assert (res.stats["max_deps"], res.stats["timeout_seconds"], res.stats["offline"]) == (150, 600.0, False)


def test_values_recorded_in_stats(tmp_path, capsys):
    import json

    s = simple_lib_scan(tmp_path)
    assert cli.main(_args(s, "--max-deps", "7", "--timeout", "33.5")) == 0
    st = json.loads(capsys.readouterr().out)["stats"]
    assert (st["max_deps"], st["timeout_seconds"], st["offline"]) == (7, 33.5, False)
    keys = list(st)
    assert keys[-3:] == ["offline", "max_deps", "timeout_seconds"] or keys.index("offline") > keys.index("query_seconds_max")


def test_budget_monkeypatch_form_still_works(tmp_path, monkeypatch):
    monkeypatch.setattr(pl, "FetchBudget", lambda clock: FetchBudget(max_dists=3, clock=clock))
    f, res = _one(_scan(tmp_path, wheels={"hub": HUB, "tok": TOK}))
    assert any(g.kind == "budget" and g.dist == "tok" for g in res.gaps)
    assert res.stats["max_deps"] == 3
