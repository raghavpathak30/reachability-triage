from reachability.snapshot_select import select_snapshot

H1 = "a" * 64
H2 = "b" * 64


def _snap(d, date, sha):
    p = d / f"osv-pypi-{date}.zip"
    p.write_bytes(b"x")
    (d / (p.name + ".sha256")).write_text(sha + "\n")
    return p


def test_newest_in_cache_with_sidecar(tmp_path):
    _snap(tmp_path, "2026-11-01", H1)
    new = _snap(tmp_path, "2026-12-01", H2)
    assert select_snapshot(tmp_path, None, None) == (new, H2)


def test_explicit_snapshot_with_sha(tmp_path):
    p = tmp_path / "osv-pypi-2026-11-12.zip"
    assert select_snapshot(tmp_path, p, H1) == (p, H1)
