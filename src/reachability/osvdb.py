import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urlsplit

OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
OSV_URL = f"https://{OSV_HOST}/PyPI/all.zip"
MAX_BYTES = 256 * 1024 * 1024
TOTAL_SECONDS = 300.0
SOCKET_TIMEOUT = 30.0
CHUNK = 64 * 1024


class OsvUpdateError(RuntimeError):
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


def _download(opener, clock: Callable[[], float]) -> bytes:
    check_url(OSV_URL)
    start = clock()
    resp = opener.open(Request(OSV_URL, headers={"User-Agent": "reachability-scan"}), timeout=SOCKET_TIMEOUT)
    try:
        final = getattr(resp, "geturl", None)
        if final is not None:
            check_url(final())
        read = getattr(resp, "read1", None) or resp.read
        parts: list[bytes] = []
        total = 0
        while True:
            if clock() - start > TOTAL_SECONDS:
                raise OsvUpdateError(f"download exceeded the {TOTAL_SECONDS:.0f} s deadline")
            chunk = read(CHUNK)
            if not chunk:
                return b"".join(parts)
            total += len(chunk)
            if total > MAX_BYTES:
                raise OsvUpdateError(f"download exceeded {MAX_BYTES} bytes")
            parts.append(chunk)
    finally:
        resp.close()


def update_snapshot(
    cache_dir: Path,
    *,
    opener=None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    clock: Callable[[], float] = time.monotonic,
) -> SnapshotFile:
    opener = opener if opener is not None else build_opener(_CheckedRedirect)
    data = _download(opener, clock)
    Path(cache_dir).mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(data).hexdigest()
    date = now().astimezone(timezone.utc).strftime("%Y-%m-%d")
    path = Path(cache_dir) / f"osv-pypi-{date}.zip"
    path.write_bytes(data)
    (path.parent / (path.name + ".sha256")).write_text(digest + "\n")
    return SnapshotFile(path, date, digest)
