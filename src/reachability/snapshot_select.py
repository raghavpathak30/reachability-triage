from pathlib import Path

from reachability.scan.advisories import SnapshotError


def select_snapshot(cache_dir: Path, snapshot: Path | None, sha256: str | None) -> tuple[Path, str]:
    if snapshot is not None:
        if sha256 is None:
            raise SnapshotError("--snapshot needs --snapshot-sha256")
        return snapshot, sha256
    found = sorted(Path(cache_dir).glob("osv-pypi-*.zip"))
    if not found:
        raise SnapshotError("no snapshot in the cache; run `reachability db update` first")
    newest = found[-1]
    side = newest.parent / (newest.name + ".sha256")
    return newest, side.read_text().strip()
