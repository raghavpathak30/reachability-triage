import shutil

import pytest

from reachability.scan.fetch import LocalDirFetcher, OfflineFetcher
from reachability.scan.pipeline import run_scan
from reachability.scan.reasons import OFFLINE_MISS_MESSAGE, TEMPLATES, ReasonCode
from tests.scan.s1_support import advisory, lib_files, make_scan, simple_lib_scan


def _offline(s, cache, **kw):
    return run_scan(s["app"], s["snapshot"], s["sha256"], OfflineFetcher(), cache_dir=cache, offline=True, **kw)


def _online(s, cache, **kw):
    return run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), cache_dir=cache, **kw)


def _drop(cache, prefix):
    for p in cache.iterdir():
        if p.name.startswith(prefix):
            shutil.rmtree(p)


def test_missing_installed_wheel_is_no_candidate_with_detail(tmp_path):
    s = simple_lib_scan(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    (f,) = _offline(s, cache).findings
    assert (f.verdict, f.reason_code, f.detail, f.evidence_level) == (
        "unknown", "NO_CANDIDATE", "not fetched: --offline", "no_target_symbol")
    assert f.message == OFFLINE_MISS_MESSAGE and f.message != TEMPLATES[ReasonCode.NO_CANDIDATE]
    assert "--offline" in f.message and "cache" in f.message


def test_missing_fix_wheel_is_no_candidate_with_detail(tmp_path):
    s = simple_lib_scan(tmp_path)
    cache = tmp_path / "cache"
    _online(s, cache)
    _drop(cache, "lib-2.0-")
    (f,) = _offline(s, cache).findings
    assert (f.reason_code, f.detail) == ("NO_CANDIDATE", "not fetched: --offline")
    assert f.message == OFFLINE_MISS_MESSAGE


def test_no_fix_version_still_decided_first(tmp_path):
    s = make_scan(tmp_path, app_files={"main.py": "import lib.core\n"}, pins={"lib": "1.0"},
                  wheels={("lib", "1.0"): lib_files()}, advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib", fixed=None)])
    cache = tmp_path / "cache"
    cache.mkdir()
    (f,) = _offline(s, cache).findings
    assert f.reason_code == "NO_FIX_VERSION"


def test_level2_unaffected(tmp_path):
    s = simple_lib_scan(tmp_path, app_files={"main.py": "x = 1\n"})
    cache = tmp_path / "cache"
    (online,) = _online(s, cache).findings
    assert online.reason_code == "NOT_IMPORTED_BY_APP_CODE"
    (cached,) = _offline(s, cache).findings
    assert cached.to_dict() == online.to_dict()
    empty = tmp_path / "empty"
    empty.mkdir()
    (missing,) = _offline(s, empty).findings
    assert missing.reason_code == "NO_CANDIDATE" and missing.detail == "not fetched: --offline"


def test_offline_closure_incomplete(tmp_path):
    s = simple_lib_scan(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    res = _offline(s, cache)
    assert res.closure_complete is False and res.closure_gaps >= 1
    assert any(g.kind == "not_fetched_offline" for g in res.gaps)


def test_wheel_status_value_in_packages(tmp_path):
    s = simple_lib_scan(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    res = _offline(s, cache)
    assert [p["wheel_status"] for p in res.packages] == ["not_fetched_offline"]
    assert res.stats["offline"] is True


def test_offline_with_wheel_dir_allowed(tmp_path):
    s = simple_lib_scan(tmp_path)
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), offline=True)
    (f,) = res.findings
    assert f.verdict == "reachable"
