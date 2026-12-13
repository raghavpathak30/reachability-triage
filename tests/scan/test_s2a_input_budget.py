import pytest

from reachability import cli
from reachability.scan import combined as comb
from reachability.scan.combined import ScanInputBudgetError, check_app_input
from reachability.scan.fetch import Fetcher
from reachability.scan.pipeline import run_scan
from tests.conftest import write_tree
from tests.scan.s1_support import advisory, lib_files, make_scan


def test_too_many_files_fails_naming_limit(tmp_path, monkeypatch):
    write_tree(tmp_path, {f"f{i}.txt": "x" for i in range(5)})
    monkeypatch.setattr(comb, "MAX_APP_FILES", 4)
    with pytest.raises(ScanInputBudgetError, match="files"):
        check_app_input(tmp_path)


def test_files_limit_counts_non_py_files(tmp_path, monkeypatch):
    write_tree(tmp_path, {"a.png": "x", "b.png": "x"})
    monkeypatch.setattr(comb, "MAX_APP_FILES", 1)
    with pytest.raises(ScanInputBudgetError):
        check_app_input(tmp_path)


def test_too_many_bytes_fails_naming_limit(tmp_path, monkeypatch):
    write_tree(tmp_path, {"a.py": "x" * 100})
    monkeypatch.setattr(comb, "MAX_APP_BYTES", 50)
    with pytest.raises(ScanInputBudgetError, match="MB"):
        check_app_input(tmp_path)


def test_bytes_limit_ignores_large_non_py_file(tmp_path, monkeypatch):
    write_tree(tmp_path, {"data.bin": "x" * 1000, "a.py": "x = 1\n"})
    monkeypatch.setattr(comb, "MAX_APP_BYTES", 50)
    assert check_app_input(tmp_path)["app_py_bytes"] == 6


def test_too_deep_fails_naming_limit(tmp_path):
    write_tree(tmp_path, {"/".join(f"d{i}" for i in range(33)) + "/x.py": ""})
    with pytest.raises(ScanInputBudgetError, match="depth limit of 32"):
        check_app_input(tmp_path)


def test_depth_32_is_allowed(tmp_path):
    write_tree(tmp_path, {"/".join(f"d{i}" for i in range(32)) + "/x.py": ""})
    assert check_app_input(tmp_path)["app_max_depth"] == 32


def test_excluded_dirs_not_counted(tmp_path, monkeypatch):
    write_tree(tmp_path, {"node_modules/a.js": "x", "node_modules/b.js": "x", ".git/c": "x", "a.py": ""})
    monkeypatch.setattr(comb, "MAX_APP_FILES", 1)
    assert check_app_input(tmp_path)["app_files_visited"] == 1


class _NeverFetch(Fetcher):
    def get_json(self, url):
        raise AssertionError("fetched")

    def download(self, *a, **k):
        raise AssertionError("fetched")


def _scan(tmp_path):
    return make_scan(tmp_path, app_files={"main.py": "x = 1\n", "b.py": ""}, pins={"lib": "1.0"},
                     wheels={("lib", "1.0"): lib_files()}, advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")])


def test_input_budget_fails_before_any_fetch(tmp_path, monkeypatch):
    s = _scan(tmp_path)
    monkeypatch.setattr(comb, "MAX_APP_FILES", 2)  # requirements.txt + two .py files = 3 visited
    with pytest.raises(ScanInputBudgetError):
        run_scan(s["app"], s["snapshot"], s["sha256"], _NeverFetch())


def test_cli_exit_2_on_input_budget(tmp_path, monkeypatch, capsys):
    s = _scan(tmp_path)
    monkeypatch.setattr(comb, "MAX_APP_FILES", 2)
    rc = cli.main(["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
                   "--wheel-dir", str(s["wheels"])])
    assert rc == 2 and "files" in capsys.readouterr().err


def test_input_stats_reported(tmp_path):
    from tests.scan.test_s1_target_codes import _run

    res = _run(_scan(tmp_path))
    assert res.stats["app_files_visited"] == 3 and res.stats["app_max_depth"] == 0
