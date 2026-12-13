import os
import re

import pytest

from reachability import cli
from reachability.scan.advisories import SnapshotError
from reachability.snapshot_select import select_snapshot
from tests.scan.s1_support import mat

H1 = "a" * 64
H2 = "b" * 64


def _snap(d, date, sha=H1, sidecar=True):
    p = d / f"osv-pypi-{date}.zip"
    p.write_bytes(b"x")
    if sidecar:
        (d / (p.name + ".sha256")).write_text(sha + "\n")
    return p


def test_newest_in_cache_with_sidecar(tmp_path):
    _snap(tmp_path, "2026-11-01", H1)
    new = _snap(tmp_path, "2026-12-01", H2)
    assert select_snapshot(tmp_path, None, None) == (new, H2)


def test_explicit_snapshot_with_sha(tmp_path):
    p = tmp_path / "osv-pypi-2026-11-12.zip"
    assert select_snapshot(tmp_path, p, H1) == (p, H1)


def test_newest_wins_by_date_not_mtime(tmp_path):
    new = _snap(tmp_path, "2026-12-01", H2)
    old = _snap(tmp_path, "2026-11-01", H1)
    os.utime(new, (1, 1))
    os.utime(old, (2_000_000_000, 2_000_000_000))
    assert select_snapshot(tmp_path, None, None)[0] == new


def test_invalid_names_ignored(tmp_path):
    good = _snap(tmp_path, "2026-11-01", H1)
    (tmp_path / "osv-pypi-2026-02-30.zip").write_bytes(b"x")
    (tmp_path / "osv-pypi-x.zip").write_bytes(b"x")
    (tmp_path / "osv-pypi-2026-12-09.zip.part").write_bytes(b"x")
    (tmp_path / "osv-pypi-2026-12-09.zip.sha256").write_text(H2)
    assert select_snapshot(tmp_path, None, None) == (good, H1)


def test_no_snapshot_has_hint(tmp_path):
    with pytest.raises(SnapshotError, match="reachability db update"):
        select_snapshot(tmp_path, None, None)


def test_missing_cache_dir_is_hint(tmp_path):
    with pytest.raises(SnapshotError, match="reachability db update"):
        select_snapshot(tmp_path / "nope", None, None)


def test_newest_without_sidecar_is_error_not_fallback(tmp_path):
    _snap(tmp_path, "2026-11-01", H1)
    _snap(tmp_path, "2026-12-01", sidecar=False)
    with pytest.raises(SnapshotError, match=re.escape("osv-pypi-2026-12-01.zip.sha256")):
        select_snapshot(tmp_path, None, None)


@pytest.mark.parametrize("text", ["", "abc\n", "g" * 64, "a" * 63, "a" * 65, H1 + " osv-pypi.zip"])
def test_malformed_sidecar_is_error(tmp_path, text):
    p = _snap(tmp_path, "2026-12-01")
    (tmp_path / (p.name + ".sha256")).write_text(text)
    with pytest.raises(SnapshotError, match="only the hex digest"):
        select_snapshot(tmp_path, None, None)


def test_uppercase_sidecar_accepted_and_lowered(tmp_path):
    p = _snap(tmp_path, "2026-12-01", H1.upper())
    assert select_snapshot(tmp_path, None, None) == (p, H1)


def test_explicit_sha_wins_over_sidecar(tmp_path):
    p = _snap(tmp_path, "2026-12-01", H1)
    assert select_snapshot(tmp_path, p, H2) == (p, H2)


def test_snapshot_alone_uses_sidecar_beside_it(tmp_path):
    p = _snap(tmp_path, "2026-12-01", H2)
    assert select_snapshot(tmp_path / "elsewhere", p, None) == (p, H2)


def test_snapshot_without_sha_or_sidecar_exit_2(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    assert cli.main(["scan", str(r["app"]), "--snapshot", str(r["snapshot"]), "--wheel-dir", str(r["wheels"])]) == 2
    assert "sidecar" in capsys.readouterr().err


def test_sha_without_snapshot_exit_2(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    _snap(cache, "2026-12-01")
    assert cli.main(["scan", str(r["app"]), "--cache-dir", str(cache), "--snapshot-sha256", H1]) == 2
    assert "--snapshot-sha256" in capsys.readouterr().err


def test_sidecar_mismatch_exit_2(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    p = cache / r["snapshot"].name
    p.write_bytes(r["snapshot"].read_bytes())
    (cache / (p.name + ".sha256")).write_text(H2 + "\n")
    assert cli.main(["scan", str(r["app"]), "--cache-dir", str(cache), "--wheel-dir", str(r["wheels"])]) == 2
    err = capsys.readouterr().err
    assert r["sha256"] in err and H2 in err


def test_missing_snapshot_exit_2(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    p = tmp_path / "nope" / "osv-pypi-2026-11-12.zip"
    assert cli.main(["scan", str(r["app"]), "--snapshot", str(p), "--snapshot-sha256", H1,
                     "--wheel-dir", str(r["wheels"])]) == 2
    assert capsys.readouterr().err.startswith("error:")
