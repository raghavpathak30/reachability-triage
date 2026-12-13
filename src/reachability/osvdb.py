import hashlib
import os
import shutil
import tempfile
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlsplit

from reachability.scan.advisories import load_snapshot
from reachability.scan.inventory import ScanError

OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
OSV_URL = f"https://{OSV_HOST}/PyPI/all.zip"
MAX_BYTES = 256 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
TOTAL_SECONDS = 300.0
SOCKET_TIMEOUT = 30.0
CHUNK = 64 * 1024


class OsvUpdateError(ScanError):
    pass


@dataclass(frozen=True)
class SnapshotFile:
    path: Path
    date: str
    sha256: str


def check_url(url: str) -> None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError as exc:
        raise OsvUpdateError("invalid port in URL") from exc
    if parts.scheme != "https":
        raise OsvUpdateError(f"only https is allowed, got {parts.scheme or 'no'} scheme")
    if host != OSV_HOST or parts.username or parts.password or port not in (None, 443):
        raise OsvUpdateError(f"host {host or '?'} is not allowed (only {OSV_HOST})")


class _CheckedRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(opener, clock: Callable[[], float], sink) -> None:
    check_url(OSV_URL)
    start = clock()
    resp = opener.open(Request(OSV_URL, headers={"User-Agent": "reachability-scan"}), timeout=SOCKET_TIMEOUT)
    try:
        final = getattr(resp, "geturl", None)
        if final is not None:
            check_url(final())
        read = getattr(resp, "read1", None) or resp.read
        total = 0
        while True:
            if clock() - start > TOTAL_SECONDS:
                raise OsvUpdateError(f"download exceeded the {TOTAL_SECONDS:.0f} s deadline")
            chunk = read(CHUNK)
            if not chunk:
                return
            total += len(chunk)
            if total > MAX_BYTES:
                raise OsvUpdateError(f"download exceeded {MAX_BYTES} bytes")
            sink(chunk)
    finally:
        resp.close()


def _verify(path: Path, digest: str) -> None:
    try:
        with zipfile.ZipFile(path) as z:
            declared = sum(i.file_size for i in z.infolist())
    except (zipfile.BadZipFile, OSError) as exc:
        raise OsvUpdateError(f"download is not a readable zip: {exc}") from exc
    if declared > MAX_UNCOMPRESSED_BYTES:
        raise OsvUpdateError(f"snapshot declares {declared} uncompressed bytes, over {MAX_UNCOMPRESSED_BYTES}")
    try:
        snap = load_snapshot(path, digest)
    except ScanError as exc:
        raise OsvUpdateError(f"snapshot refused: {exc}") from exc
    if snap.records_loaded == 0:
        raise OsvUpdateError("snapshot has no advisory records; refusing to use it")


def update_snapshot(
    cache_dir: Path,
    *,
    opener=None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    clock: Callable[[], float] = time.monotonic,
) -> SnapshotFile:
    opener = opener if opener is not None else build_opener(_CheckedRedirect)
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    date = now().astimezone(timezone.utc).strftime("%Y-%m-%d")
    name = f"osv-pypi-{date}.zip"
    # load_snapshot checks the filename, so the download sits under its final name in a private directory.
    work = Path(tempfile.mkdtemp(prefix=".osv-update-", dir=cache_dir))
    try:
        tmp = work / name
        hasher = hashlib.sha256()
        with tmp.open("wb") as f:
            def sink(chunk: bytes) -> None:
                hasher.update(chunk)
                f.write(chunk)

            _download(opener, clock, sink)
        digest = hasher.hexdigest()
        _verify(tmp, digest)
        final = cache_dir / name
        side_final = cache_dir / (name + ".sha256")
        side_new = work / (name + ".sha256")
        side_new.write_text(digest + "\n")
        side_prev = work / "previous.sha256"
        had_prev = side_final.exists()
        if had_prev:
            shutil.copy2(side_final, side_prev)
        os.replace(side_new, side_final)
        try:
            os.replace(tmp, final)
        except BaseException:
            if had_prev:
                os.replace(side_prev, side_final)
            else:
                side_final.unlink(missing_ok=True)
            raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return SnapshotFile(final, date, digest)
