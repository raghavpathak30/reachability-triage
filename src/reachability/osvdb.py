import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, build_opener

OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
OSV_URL = f"https://{OSV_HOST}/PyPI/all.zip"


@dataclass(frozen=True)
class SnapshotFile:
    path: Path
    date: str
    sha256: str


def update_snapshot(
    cache_dir: Path,
    *,
    opener=None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> SnapshotFile:
    Path(cache_dir).mkdir(parents=True, exist_ok=True)
    opener = opener if opener is not None else build_opener()
    resp = opener.open(Request(OSV_URL, headers={"User-Agent": "reachability-scan"}), timeout=30.0)
    try:
        data = resp.read()
    finally:
        resp.close()
    digest = hashlib.sha256(data).hexdigest()
    date = now().astimezone(timezone.utc).strftime("%Y-%m-%d")
    path = Path(cache_dir) / f"osv-pypi-{date}.zip"
    path.write_bytes(data)
    (path.parent / (path.name + ".sha256")).write_text(digest + "\n")
    return SnapshotFile(path, date, digest)
