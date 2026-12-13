import os
import shutil
from pathlib import Path

import pytest

from reachability import cacheclear, cachelock, cli
from reachability.cachelock import CacheLockError, shared
from reachability.scan.fetch import LocalDirFetcher, _vet_entry, fetch_dist
from tests.scan.s1_support import simple_lib_scan

SHA = "ab" * 32


def _populate(cache: Path):
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "osv-pypi-2026-12-01.zip").write_bytes(b"zip")
    (cache / "osv-pypi-2026-12-01.zip.sha256").write_text(SHA + "\n")
    (cache / "unknown.txt").write_text("keep")
    (cache / "unknown_dir").mkdir()
    (cache / "unknown_dir" / "f").write_text("keep")
    (cache / ".lock").write_text("")
    for n in (1, 2):
        e = cache / f"lib-1.0-{SHA}-r{n}"
        (e / "tree" / "lib").mkdir(parents=True)
        (e / "tree" / "lib" / "core.py").write_text("x=1\n")
        (e / "gaps.json").write_text('{"unparsed": [], "metadata_skipped": []}')
        (e / "COMPLETE").write_text("ok\n")
    d = cache / "fix-commits" / "owner" / "repo"
    d.mkdir(parents=True)
    (d / ("a" * 40 + ".diff")).write_text("diff")
    (d / ("b" * 40 + ".diff")).write_text("diff")
    (d / "notes.txt").write_text("keep")


def _names(cache):
    return sorted(str(p.relative_to(cache)) for p in cache.rglob("*"))


def test_removes_wheels_and_diffs_only(tmp_path):
    _populate(tmp_path)
    counts = cacheclear.clear_cache(tmp_path)
    assert (counts.wheels, counts.diffs) == (2, 2)
    left = _names(tmp_path)
    assert "osv-pypi-2026-12-01.zip" in left and "osv-pypi-2026-12-01.zip.sha256" in left
    assert "unknown.txt" in left and "unknown_dir/f" in left and ".lock" in left
    assert "fix-commits/owner/repo/notes.txt" in left
    assert not any(n.startswith("lib-") for n in left)
    assert not any(n.endswith(".diff") for n in left)


def test_empty_fix_commit_dirs_are_removed(tmp_path):
    (tmp_path / "fix-commits" / "o" / "r").mkdir(parents=True)
    (tmp_path / "fix-commits" / "o" / "r" / ("c" * 40 + ".diff")).write_text("d")
    (tmp_path / "x").write_text("keep")
    cacheclear.clear_cache(tmp_path)
    assert not (tmp_path / "fix-commits").exists() and (tmp_path / "x").exists()


def test_old_extract_version_entries_removed(tmp_path):
    e = tmp_path / f"lib-1.0-{SHA}-r1"
    (e / "tree").mkdir(parents=True)
    (e / "COMPLETE").write_text("ok\n")
    assert cacheclear.clear_cache(tmp_path).wheels == 1 and not e.exists()


def test_symlinked_entry_and_symlinked_fix_commits_not_followed(tmp_path):
    outside = tmp_path / "outside"
    (outside / "tree").mkdir(parents=True)
    (outside / "tree" / "keep.py").write_text("x")
    (outside / "owner" / "repo").mkdir(parents=True)
    (outside / "owner" / "repo" / ("d" * 40 + ".diff")).write_text("d")
    cache = tmp_path / "cache"
    cache.mkdir()
    os.symlink(outside, cache / f"lib-1.0-{SHA}-r2")
    os.symlink(outside, cache / "fix-commits")
    counts = cacheclear.clear_cache(cache)
    assert (counts.wheels, counts.diffs) == (0, 0)
    assert (outside / "tree" / "keep.py").exists() and (outside / "owner" / "repo" / ("d" * 40 + ".diff")).exists()
    assert os.path.islink(cache / f"lib-1.0-{SHA}-r2")


def test_symlinked_owner_dir_and_diff_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ("e" * 40 + ".diff")).write_text("d")
    cache = tmp_path / "cache"
    (cache / "fix-commits" / "o").mkdir(parents=True)
    os.symlink(outside, cache / "fix-commits" / "o" / "r")
    cacheclear.clear_cache(cache)
    assert (outside / ("e" * 40 + ".diff")).exists()


def test_refused_while_scan_running_deletes_nothing_exit_2(tmp_path, capsys):
    _populate(tmp_path)
    before = _names(tmp_path)
    with shared(tmp_path):
        assert cli.main(["cache", "clear", "--cache-dir", str(tmp_path)]) == 2
    assert "scan is running" in capsys.readouterr().err
    assert _names(tmp_path) == before


def test_refused_without_locking_exit_2(tmp_path, monkeypatch, capsys):
    _populate(tmp_path)
    before = _names(tmp_path)
    monkeypatch.setattr(cachelock, "fcntl", None)
    assert cli.main(["cache", "clear", "--cache-dir", str(tmp_path)]) == 2
    assert _names(tmp_path) == before


def test_interrupted_clear_leaves_no_entry_that_vets(tmp_path, monkeypatch):
    s = simple_lib_scan(tmp_path)
    store = tmp_path / "st"
    fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    entry = next(p for p in store.iterdir() if p.name.startswith("lib-"))
    assert _vet_entry(entry) is not None
    real = shutil.rmtree

    def partial(path, *a, **k):
        shutil.rmtree = real
        (Path(path) / "tree" / "lib" / "core.py").unlink()
        raise OSError("disk went away")

    monkeypatch.setattr(cacheclear.shutil, "rmtree", partial)
    with pytest.raises(OSError):
        cacheclear.clear_cache(store)
    assert _vet_entry(entry) is None


def test_missing_cache_dir_exit_0_creates_nothing(tmp_path, capsys):
    missing = tmp_path / "nope"
    assert cli.main(["cache", "clear", "--cache-dir", str(missing)]) == 0
    assert not missing.exists()
    assert "0 wheel" in capsys.readouterr().out


def test_empty_cache_dir_creates_nothing(tmp_path):
    assert cli.main(["cache", "clear", "--cache-dir", str(tmp_path)]) == 0
    assert list(tmp_path.iterdir()) == []


def test_prints_counts(tmp_path, capsys):
    _populate(tmp_path)
    assert cli.main(["cache", "clear", "--cache-dir", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "removed 2 wheel entries and 2 fix-commit diffs\n"
