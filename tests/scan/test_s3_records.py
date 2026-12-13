"""S3 fixtures against what was committed before any eval run (DECISIONS §35)."""

import hashlib
import json

import pytest

from tests.scan.s1_support import REPO_ROOT, mat

FIX = REPO_ROOT / "tests" / "fixtures" / "app_scan"
MANIFEST = json.loads((FIX / "eval" / "records_manifest.json").read_text())
PINS = json.loads((FIX / "eval" / "real_wheels.json").read_text())
SNAP_OLD = "c7ea4e15b83912960fc5cbd42c6003dd630e422ec4dfbfc4ed19445573e1b08c"
SNAP_NEW = "465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _records():
    files = [*FIX.glob("advisories/*.json"), *FIX.glob("advisories/synthetic/*.json"), *FIX.glob("eval/*/advisories/*.json")]
    return {p.relative_to(FIX).as_posix(): p for p in files}


def test_every_committed_record_matches_the_manifest():
    records = _records()
    assert set(records) == set(MANIFEST)
    assert {rel: _sha(p) for rel, p in records.items()} == {rel: m["sha256"] for rel, m in MANIFEST.items()}


def test_notice_of_each_record_dir_names_its_snapshot():
    for rel, entry in MANIFEST.items():
        source = entry["source_snapshot_sha256"]
        if source == "synthetic":
            assert "/synthetic/" in rel
            continue
        assert source in (SNAP_OLD, SNAP_NEW)
        assert source in ((FIX / rel).parent / "NOTICE").read_text(), rel


def test_fix_commit_diffs_match_the_pins():
    e1b = FIX / "eval" / "E1b" / "wheels" / "fix-commits"
    for key, digest in PINS["fix_commit_diffs_sha256"].items():
        root = e1b if key.startswith("agronholm/") else FIX / "fixcommits"
        assert _sha(root / f"{key}.diff") == digest, key


def _app_pins(row):
    lockdir = FIX / "lockfiles" / row if row in ("M1", "T9", "T10") else None
    src = {"E2": "E1", "T6": "E1", "T7": "E1"}.get(row, row)
    text = ((lockdir or FIX / "eval" / src) / "requirements.txt").read_text()
    return {line.split(";")[0].split()[0] for line in text.splitlines() if "==" in line and "win32" not in line}


@pytest.mark.parametrize("row", sorted(PINS["rows"]))
def test_row_pins_cover_the_row_lock(row):
    installed = {p["pin"] for p in PINS["rows"][row] if p["role"] == "installed"}
    assert installed == _app_pins(row)
    assert all(p["pin"] in PINS["wheels"] for p in PINS["rows"][row])


def test_first_fixed_standins_hold_only_modules_the_installed_one_has():
    for d in sorted(mat.STANDIN_DIR.iterdir()):
        assert d.name in ("NOTICE", "licenses") or (d / "wheel.json").is_file()
    for dist, old, new in (("signxml", "4.0.3", "4.0.4"), ("django", "4.2.13", "4.2.14"), ("werkzeug", "3.0.5", "3.0.6"),
                           ("starlette", "1.0.1", "1.1.0"), ("langchain-openai", "1.1.13", "1.1.14")):
        _d, _v, files_old, _kw = mat.standin_wheel(dist, old)
        _d, _v, files_new, _kw = mat.standin_wheel(dist, new, base=old)
        assert set(files_old) == set(files_new) and files_old != files_new
