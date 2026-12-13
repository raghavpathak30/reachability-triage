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
