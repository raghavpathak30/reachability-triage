import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from reachability.osvdb import OSV_URL, update_snapshot


class FakeResp:
    def __init__(self, data: bytes, url: str = OSV_URL):
        self.buf = io.BytesIO(data)
        self._url = url
        self.closed = False

    def read(self, n=-1):
        return self.buf.read(n)

    read1 = read

    def geturl(self):
        return self._url

    def close(self):
        self.closed = True


class FakeOpener:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append((req.full_url, timeout))
        return self.resp


def make_zip(n=1, extra=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(n):
            rec = {
                "id": f"GHSA-aaaa-bbbb-c{i:03d}",
                "summary": "s",
                "affected": [{"package": {"name": "lib", "ecosystem": "PyPI"},
                              "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}],
            }
            z.writestr(f"{rec['id']}.json", json.dumps(rec))
        for name, data in extra:
            z.writestr(name, data)
    return buf.getvalue()


def _now():
    return datetime(2026, 12, 13, 5, 0, tzinfo=timezone.utc)


def test_writes_zip_and_sidecar(tmp_path):
    data = make_zip()
    snap = update_snapshot(tmp_path, opener=FakeOpener(FakeResp(data)), now=_now)
    assert snap.path == tmp_path / "osv-pypi-2026-12-13.zip"
    assert snap.path.read_bytes() == data
    side = tmp_path / "osv-pypi-2026-12-13.zip.sha256"
    assert side.read_text() == hashlib.sha256(data).hexdigest() + "\n"
    assert snap.date == "2026-12-13"


def test_hash_matches_bytes(tmp_path):
    data = make_zip(2)
    snap = update_snapshot(tmp_path, opener=FakeOpener(FakeResp(data)), now=_now)
    assert snap.sha256 == hashlib.sha256(data).hexdigest()


import urllib.request as ur

import pytest

from reachability import osvdb
from reachability.osvdb import OSV_HOST, OsvUpdateError, _CheckedRedirect, check_url


@pytest.mark.parametrize(
    "url",
    [
        "http://" + OSV_HOST + "/PyPI/all.zip",
        "https://evil.example/PyPI/all.zip",
        "https://" + OSV_HOST + ".evil.example/x",
        "https://user@" + OSV_HOST + "/x",
        "https://" + OSV_HOST + ":8443/x",
        "ftp://" + OSV_HOST + "/x",
    ],
)
def test_check_url_refuses(url):
    with pytest.raises(OsvUpdateError):
        check_url(url)


def test_check_url_accepts_port_443():
    check_url("https://" + OSV_HOST + ":443/PyPI/all.zip")


def test_http_url_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "OSV_URL", "http://" + OSV_HOST + "/PyPI/all.zip")
    op = FakeOpener(FakeResp(make_zip()))
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=op, now=_now)
    assert op.calls == []


def test_other_host_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "OSV_URL", "https://evil.example/PyPI/all.zip")
    op = FakeOpener(FakeResp(make_zip()))
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=op, now=_now)
    assert op.calls == []


def test_userinfo_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "OSV_URL", "https://u:p@" + OSV_HOST + "/PyPI/all.zip")
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=FakeOpener(FakeResp(b"x")), now=_now)


def test_redirect_to_bad_host_rejected():
    h = _CheckedRedirect()
    req = ur.Request(OSV_URL)
    with pytest.raises(OsvUpdateError):
        h.redirect_request(req, None, 302, "Found", {}, "https://evil.example/y")
    with pytest.raises(OsvUpdateError):
        h.redirect_request(req, None, 302, "Found", {}, "http://" + OSV_HOST + "/y")


def test_redirect_back_to_good_host_allowed():
    h = _CheckedRedirect()
    req = ur.Request(OSV_URL)
    assert h.redirect_request(req, None, 302, "Found", {}, "https://" + OSV_HOST + "/other") is not None


def test_final_url_rechecked(tmp_path):
    resp = FakeResp(b"x", url="https://evil.example/x")
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=FakeOpener(resp), now=_now)
    assert resp.closed


def test_oversize_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "MAX_BYTES", 100)
    resp = FakeResp(b"a" * 5000)
    with pytest.raises(OsvUpdateError, match="exceeded"):
        update_snapshot(tmp_path, opener=FakeOpener(resp), now=_now)
    assert resp.closed
    assert list(tmp_path.glob("osv-pypi-*")) == []


def test_deadline_exceeded(tmp_path):
    t = [0.0]

    class SlowResp(FakeResp):
        def read1(self, n=-1):
            t[0] += 200.0
            return self.buf.read(n)

    with pytest.raises(OsvUpdateError, match="deadline|exceeded"):
        update_snapshot(tmp_path, opener=FakeOpener(SlowResp(b"a" * 100000)), now=_now, clock=lambda: t[0])


def test_trickling_server_hits_deadline(tmp_path):
    t = [0.0]

    class Trickle(FakeResp):
        def read1(self, n=-1):
            t[0] += 1.0
            return b"x"

    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=FakeOpener(Trickle(b"")), now=_now, clock=lambda: t[0])
    assert t[0] <= osvdb.TOTAL_SECONDS + 2


def test_no_network_attempt_in_tests(tmp_path):
    with pytest.raises(RuntimeError, match="network blocked"):
        update_snapshot(tmp_path, now=_now)
    assert list(tmp_path.glob("osv-pypi-*")) == []


def _fail_update(tmp_path, data, **kw):
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=FakeOpener(FakeResp(data)), now=_now, **kw)


def test_bad_zip_rejected(tmp_path):
    _fail_update(tmp_path, b"not a zip at all")
    assert list(tmp_path.iterdir()) == []


def test_uncompressed_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "MAX_UNCOMPRESSED_BYTES", 50)
    _fail_update(tmp_path, make_zip(3))
    assert list(tmp_path.iterdir()) == []


def test_empty_snapshot_rejected(tmp_path):
    _fail_update(tmp_path, make_zip(0, extra=[("README.txt", b"hello")]))
    assert list(tmp_path.iterdir()) == []


def test_sidecar_written_before_zip_replace(tmp_path, monkeypatch):
    events = []
    real = os.replace

    def spy(src, dst):
        events.append(("replace", str(dst), (tmp_path / "osv-pypi-2026-12-13.zip.sha256").exists()))
        return real(src, dst)

    monkeypatch.setattr(osvdb.os, "replace", spy)
    update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip())), now=_now)
    assert [e[1] for e in events] == [
        str(tmp_path / "osv-pypi-2026-12-13.zip.sha256"),
        str(tmp_path / "osv-pypi-2026-12-13.zip"),
    ]
    assert events[1][2] is True


def _earlier_same_day(tmp_path):
    update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(1))), now=_now)
    return {p.name: p.read_bytes() for p in tmp_path.iterdir()}


def _still_verifies(tmp_path):
    from reachability.scan.advisories import load_snapshot
    from reachability.snapshot_select import select_snapshot

    path, sha = select_snapshot(tmp_path, None, None)
    assert load_snapshot(path, sha).records_loaded == 1


def test_sidecar_write_failure_keeps_same_day_snapshot(tmp_path, monkeypatch):
    before = _earlier_same_day(tmp_path)
    real = Path.write_text

    def flaky(self, *a, **k):
        if self.name.endswith(".sha256"):
            raise OSError(28, "No space left on device")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "write_text", flaky)
    with pytest.raises(OSError):
        update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(2))), now=_now)
    monkeypatch.undo()
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    _still_verifies(tmp_path)


def _fail_zip_replace(monkeypatch):
    real = os.replace

    def flaky(src, dst):
        if str(dst).endswith(".zip"):
            raise OSError(5, "I/O error")
        return real(src, dst)

    monkeypatch.setattr(osvdb.os, "replace", flaky)


def test_zip_replace_failure_restores_same_day_snapshot(tmp_path, monkeypatch):
    before = _earlier_same_day(tmp_path)
    _fail_zip_replace(monkeypatch)
    with pytest.raises(OSError):
        update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(2))), now=_now)
    monkeypatch.undo()
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    _still_verifies(tmp_path)


def test_zip_replace_failure_without_earlier_snapshot_leaves_nothing(tmp_path, monkeypatch):
    _fail_zip_replace(monkeypatch)
    with pytest.raises(OSError):
        update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(2))), now=_now)
    assert list(tmp_path.iterdir()) == []


def test_failure_leaves_previous_snapshot_intact(tmp_path):
    update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip())),
                    now=lambda: datetime(2026, 12, 1, tzinfo=timezone.utc))
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    _fail_update(tmp_path, b"junk")
    _fail_update(tmp_path, make_zip(0))
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_same_day_failure_keeps_that_days_files(tmp_path):
    update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip())), now=_now)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    _fail_update(tmp_path, b"junk")
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_temp_file_removed_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "MAX_BYTES", 10)
    _fail_update(tmp_path, make_zip())
    assert list(tmp_path.iterdir()) == []


def test_same_day_rerun_replaces(tmp_path):
    update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(1))), now=_now)
    snap = update_snapshot(tmp_path, opener=FakeOpener(FakeResp(make_zip(2))), now=_now)
    assert snap.path.read_bytes() == make_zip(2)
    assert (tmp_path / (snap.path.name + ".sha256")).read_text() == snap.sha256 + "\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == [snap.path.name, snap.path.name + ".sha256"]
