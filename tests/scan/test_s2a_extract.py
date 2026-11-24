import hashlib

from reachability.scan import fetch as fetch_mod
from reachability.scan.fetch import LocalDirFetcher, fetch_dist
from reachability.scan.wheel_extract import MAX_METADATA_BYTES, extract_wheel
from tests.scan.test_s1_extract_rules import make_wheel

BASE = [("p/__init__.py", b"x = 1\n", None), ("p-1.0.dist-info/RECORD", b"", None)]


def _written(out):
    return sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())


def test_metadata_and_entry_points_written(tmp_path):
    whl = make_wheel(
        tmp_path / "w.whl",
        BASE + [("p-1.0.dist-info/METADATA", b"Name: p\n", None),
                ("p-1.0.dist-info/entry_points.txt", b"[console_scripts]\np = p:main\n", None),
                ("p-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n", None)],
    )
    extract_wheel(whl, tmp_path / "out")
    assert _written(tmp_path / "out") == [
        "p-1.0.dist-info/METADATA", "p-1.0.dist-info/RECORD", "p-1.0.dist-info/entry_points.txt", "p/__init__.py"]


def test_nested_dist_info_metadata_not_written(tmp_path):
    whl = make_wheel(
        tmp_path / "w.whl",
        BASE + [("p/vendor/x-1.0.dist-info/METADATA", b"Name: x\n", None),
                ("p/vendor/x-1.0.dist-info/entry_points.txt", b"[a]\n", None)],
    )
    extract_wheel(whl, tmp_path / "out")
    assert _written(tmp_path / "out") == ["p-1.0.dist-info/RECORD", "p/__init__.py"]


def test_overcap_metadata_is_skipped_not_rejected(tmp_path):
    whl = make_wheel(
        tmp_path / "w.whl",
        BASE + [("p-1.0.dist-info/METADATA", b"M" * (MAX_METADATA_BYTES + 1), None),
                ("p-1.0.dist-info/entry_points.txt", b"E" * (11 * 1024 * 1024), None)],
    )
    skipped: list = []
    extract_wheel(whl, tmp_path / "out", skipped)
    assert _written(tmp_path / "out") == ["p-1.0.dist-info/RECORD", "p/__init__.py"]
    assert skipped == [("p-1.0.dist-info/METADATA", "1-10 MB"), ("p-1.0.dist-info/entry_points.txt", ">10 MB")]


def test_metadata_at_cap_is_kept(tmp_path):
    whl = make_wheel(tmp_path / "w.whl", BASE + [("p-1.0.dist-info/METADATA", b"M" * MAX_METADATA_BYTES, None)])
    skipped: list = []
    extract_wheel(whl, tmp_path / "out", skipped)
    assert skipped == [] and (tmp_path / "out" / "p-1.0.dist-info" / "METADATA").is_file()


def _fetcher_dir(tmp_path, members):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    whl = make_wheel(wheels / "p-1.0-py3-none-any.whl", members)
    (wheels / (whl.name + ".sha256")).write_text(hashlib.sha256(whl.read_bytes()).hexdigest())
    return wheels


def test_overcap_metadata_gap_survives_cache_hit(tmp_path):
    wheels = _fetcher_dir(tmp_path, BASE + [("p-1.0.dist-info/METADATA", b"M" * (MAX_METADATA_BYTES + 5), None)])
    f = LocalDirFetcher(wheels)
    fd, gaps = fetch_dist("p", "1.0", f, tmp_path / "store")
    assert fd.status == "fetched" and (fd.root / "p" / "__init__.py").is_file()
    assert [(g.kind, g.dist) for g in gaps] == [("metadata_skipped", "p")]
    assert "METADATA" in gaps[0].detail and "1-10 MB" in gaps[0].detail
    fd2, gaps2 = fetch_dist("p", "1.0", f, tmp_path / "store")  # cache hit: the same gap
    assert [g.to_dict() for g in gaps2] == [g.to_dict() for g in gaps]


def test_old_r1_cache_entry_is_not_used_and_entry_rebuilt(tmp_path):
    wheels = _fetcher_dir(tmp_path, BASE + [("p-1.0.dist-info/METADATA", b"Name: p\n", None)])
    digest = (wheels / "p-1.0-py3-none-any.whl.sha256").read_text().strip()
    store = tmp_path / "store"
    old = store / f"p-1.0-{digest}-r1"
    (old / "tree" / "p").mkdir(parents=True)
    (old / "tree" / "p" / "__init__.py").write_text("stale = True\n")
    (old / "gaps.json").write_text("[]")
    (old / "COMPLETE").write_text("ok\n")
    assert fetch_mod.EXTRACT_RULES_VERSION == 2

    class Counting(LocalDirFetcher):
        downloads = 0

        def download(self, *a, **k):
            type(self).downloads += 1
            super().download(*a, **k)

    fd, _ = fetch_dist("p", "1.0", Counting(wheels), store)
    assert Counting.downloads == 1
    assert fd.root.parent.name == f"p-1.0-{digest}-r2"
    assert (fd.root / "p-1.0.dist-info" / "METADATA").is_file()
