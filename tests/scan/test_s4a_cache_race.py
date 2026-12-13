import os
import shutil

from reachability.scan.fetch import LocalDirFetcher, _vet_entry, fetch_dist
from tests.scan.s1_support import simple_lib_scan


def _entry(store):
    return next(p for p in store.iterdir() if p.name.startswith("lib-1.0-"))


class Racing(LocalDirFetcher):
    """Another process finishes the same entry while this download is running."""

    def __init__(self, wheel_dir, donor_entry, store):
        super().__init__(wheel_dir)
        self.donor, self.store = donor_entry, store

    def download(self, url, dest, **kw):
        super().download(url, dest, **kw)
        shutil.copytree(self.donor, self.store / self.donor.name)
        self.ino = os.stat(self.store / self.donor.name / "tree" / "lib" / "core.py").st_ino


def test_vetted_entry_created_meanwhile_is_kept(tmp_path):
    s = simple_lib_scan(tmp_path)
    donor_store = tmp_path / "donor"
    fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), donor_store)
    store = tmp_path / "st"
    store.mkdir()
    f = Racing(s["wheels"], _entry(donor_store), store)
    fd, _ = fetch_dist("lib", "1.0", f, store)
    entry = _entry(store)
    assert _vet_entry(entry) is not None and fd.status == "fetched" and fd.root == entry / "tree"
    assert os.stat(entry / "tree" / "lib" / "core.py").st_ino == f.ino


def test_kept_entry_is_not_deleted_even_when_rename_loses(tmp_path, monkeypatch):
    s = simple_lib_scan(tmp_path)
    donor_store = tmp_path / "donor"
    fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), donor_store)
    store = tmp_path / "st"
    store.mkdir()
    entry_name = _entry(donor_store).name
    real_exists = type(store).exists

    def hide_once(self):
        # the race happens between the exists() check and the rename
        if self.name == entry_name and not hasattr(hide_once, "done"):
            hide_once.done = True
            return False
        return real_exists(self)

    monkeypatch.setattr(type(store), "exists", hide_once)
    f = Racing(s["wheels"], _entry(donor_store), store)
    fd, _ = fetch_dist("lib", "1.0", f, store)
    assert fd.status == "fetched" and _vet_entry(store / entry_name) is not None
    assert os.stat(store / entry_name / "tree" / "lib" / "core.py").st_ino == f.ino


def test_corrupt_entry_still_replaced(tmp_path):
    s = simple_lib_scan(tmp_path)
    store = tmp_path / "st"
    fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    entry = _entry(store)
    (entry / "COMPLETE").unlink()
    (entry / "tree" / "lib" / "junk.py").write_text("bad")
    fd, _ = fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    assert _vet_entry(entry) is not None
    assert not (entry / "tree" / "lib" / "junk.py").exists() and (fd.root / "lib" / "core.py").is_file()


def test_corrupt_entry_loses_complete_marker_first(tmp_path, monkeypatch):
    from reachability.scan import fetch as fetch_mod

    s = simple_lib_scan(tmp_path)
    store = tmp_path / "st"
    fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    entry = _entry(store)
    (entry / "tree" / "lib" / "junk.py").write_text("bad")
    (entry / "gaps.json").write_text("not json")
    seen = {}

    def failing_rmtree(path, *a, **k):
        seen["complete"] = (entry / "COMPLETE").exists()
        raise OSError("interrupted")

    monkeypatch.setattr(fetch_mod.shutil, "rmtree", failing_rmtree)
    fd, _ = fetch_dist("lib", "1.0", LocalDirFetcher(s["wheels"]), store)
    assert seen["complete"] is False and _vet_entry(entry) is None
