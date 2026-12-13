import hashlib
import io
from datetime import datetime, timezone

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


def _now():
    return datetime(2026, 12, 13, 5, 0, tzinfo=timezone.utc)


def test_writes_zip_and_sidecar(tmp_path):
    data = b"zipbytes"
    snap = update_snapshot(tmp_path, opener=FakeOpener(FakeResp(data)), now=_now)
    assert snap.path == tmp_path / "osv-pypi-2026-12-13.zip"
    assert snap.path.read_bytes() == data
    side = tmp_path / "osv-pypi-2026-12-13.zip.sha256"
    assert side.read_text() == hashlib.sha256(data).hexdigest() + "\n"
    assert snap.date == "2026-12-13"


def test_hash_matches_bytes(tmp_path):
    data = b"other"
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
    op = FakeOpener(FakeResp(b"x"))
    with pytest.raises(OsvUpdateError):
        update_snapshot(tmp_path, opener=op, now=_now)
    assert op.calls == []


def test_other_host_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(osvdb, "OSV_URL", "https://evil.example/PyPI/all.zip")
    op = FakeOpener(FakeResp(b"x"))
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
