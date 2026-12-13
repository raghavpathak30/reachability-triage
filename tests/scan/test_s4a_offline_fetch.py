import os
import shutil

import pytest

from reachability.scan.fetch import FetchBudget, LocalDirFetcher, OfflineFetcher, _vet_entry, fetch_dist, fetch_dists
from reachability.scan.lock_wheels import LockEntry
from reachability.scan.wheel_select import Candidate
from tests.scan.s1_support import simple_lib_scan

OFFLINE_DETAIL = "lib==1.0: not fetched: --offline"


def _warm(tmp_path):
    s = simple_lib_scan(tmp_path)
    store = tmp_path / "st"
    fd, _ = fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    entry = next(p for p in store.iterdir() if p.name.startswith("lib-1.0-"))
    return s, store, entry, fd


def test_hit_by_name_version_without_network(tmp_path):
    _, store, entry, online = _warm(tmp_path)
    fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)
    assert fd.status == "fetched" and fd.root == entry / "tree" == online.root
    assert gaps == [] and fd.sha256 == online.sha256


def test_miss_is_gap_not_exception(tmp_path):
    store = tmp_path / "st"
    store.mkdir()
    fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)
    assert (fd.status, fd.reason) == ("not_fetched_offline", "not fetched: --offline")
    assert [(g.kind, g.dist, g.detail) for g in gaps] == [("not_fetched_offline", "lib", OFFLINE_DETAIL)]


def test_two_candidate_entries_is_miss_with_reason(tmp_path):
    _, store, entry, _ = _warm(tmp_path)
    twin = store / entry.name.replace(entry.name.split("-")[2], "c" * 64)
    shutil.copytree(entry, twin)
    fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)
    assert fd.status == "not_fetched_offline"
    assert gaps[0].detail == "lib==1.0: several cached entries match; not guessing"


def test_incomplete_entry_ignored(tmp_path):
    _, store, entry, _ = _warm(tmp_path)
    (entry / "COMPLETE").unlink()
    fd, _ = fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)
    assert fd.status == "not_fetched_offline"


def test_other_version_and_rules_version_ignored(tmp_path):
    _, store, entry, _ = _warm(tmp_path)
    entry.rename(store / entry.name.replace("-r2", "-r1"))
    assert fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)[0].status == "not_fetched_offline"
    assert fetch_dist("lib", "2.0", OfflineFetcher(), store, offline=True)[0].status == "not_fetched_offline"


def test_req_hashes_filter_applies(tmp_path):
    _, store, entry, online = _warm(tmp_path)
    fd, _ = fetch_dist("lib", "1.0", OfflineFetcher(), store, req_hashes=("sha256:" + "d" * 64,), offline=True)
    assert fd.status == "not_fetched_offline"
    fd, _ = fetch_dist("lib", "1.0", OfflineFetcher(), store, req_hashes=("sha256:" + online.sha256.upper(),), offline=True)
    assert fd.status == "fetched"


def _lock(sha, filename="lib-1.0-py3-none-any.whl"):
    return LockEntry("https://pypi.org/simple", (Candidate(filename, f"https://files.pythonhosted.org/x/{filename}", sha),), False)


def test_lock_wheel_entry_found_by_sha(tmp_path):
    s, store, entry, online = _warm(tmp_path)
    fd, _ = fetch_dist("lib", "1.0", OfflineFetcher(), store, lock=_lock(online.sha256), offline=True)
    assert fd.status == "fetched" and fd.root == entry / "tree"


def test_lock_wheel_with_empty_cache_is_not_fetched_offline(tmp_path):
    store = tmp_path / "st"
    fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, lock=_lock("e" * 64), offline=True)
    assert fd.status == "not_fetched_offline" and gaps[0].kind == "not_fetched_offline"
    assert not store.exists()


def test_lock_rules_win_before_store(tmp_path):
    _, store, _, _ = _warm(tmp_path)
    sdist_only = LockEntry("https://pypi.org/simple", (), True)
    fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, lock=sdist_only, offline=True)
    assert fd.status == "no_wheel" and gaps[0].kind == "no_wheel"
    git = LockEntry(None, (), False, "git")
    assert fetch_dist("lib", "1.0", OfflineFetcher(), store, lock=git, offline=True)[0].status == "no_wheel"


def test_read_only_or_missing_cache_is_a_miss_not_dist_error(tmp_path):
    for store in (tmp_path / "missing", tmp_path / "afile"):
        if store.name == "afile":
            store.write_text("x")
        fd, gaps = fetch_dist("lib", "1.0", OfflineFetcher(), store, offline=True)
        assert fd.status == "not_fetched_offline" and [g.kind for g in gaps] == ["not_fetched_offline"]


def test_offline_creates_no_directory(tmp_path):
    store = tmp_path / "st" / "deeper"
    result = fetch_dists([("lib", "1.0"), ("other", "2.0")], OfflineFetcher(), store, offline=True)
    assert not (tmp_path / "st").exists()
    assert {fd.status for fd in result.dists.values()} == {"not_fetched_offline"}
    assert list(tmp_path.iterdir()) == []


def test_offline_consumes_budget_slot(tmp_path):
    store = tmp_path / "st"
    store.mkdir()
    budget = FetchBudget(max_dists=1)
    a, _ = fetch_dist("lib", "1.0", OfflineFetcher(), store, budget=budget, offline=True)
    b, gaps = fetch_dist("other", "1.0", OfflineFetcher(), store, budget=budget, offline=True)
    assert a.status == "not_fetched_offline" and b.status == "budget" and gaps[0].kind == "budget"


def test_gap_kind_is_closure_and_unseen_kind():
    from reachability.scan.models import CLOSURE_GAP_KINDS, Gap, closure_gaps
    from reachability.scan.unseen import UNSEEN_GAP_KINDS

    assert "not_fetched_offline" in CLOSURE_GAP_KINDS and "not_fetched_offline" in UNSEEN_GAP_KINDS
    assert closure_gaps([Gap("not_fetched_offline", "lib", "x")]) == 1
