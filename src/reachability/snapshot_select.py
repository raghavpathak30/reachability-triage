import datetime
import re
from pathlib import Path

from reachability.scan.advisories import SnapshotError

_NAME = re.compile(r"osv-pypi-([0-9]{4})-([0-9]{2})-([0-9]{2})\.zip", re.ASCII)
_HEX64 = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)


def _date_of(name: str) -> datetime.date | None:
    m = _NAME.fullmatch(name)
    if not m:
        return None
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _read_sidecar(snapshot: Path) -> str:
    side = snapshot.parent / (snapshot.name + ".sha256")
    try:
        text = side.read_text(encoding="ascii").strip()
    except FileNotFoundError as exc:
        raise SnapshotError(
            f"no sidecar {side}: it must hold only the hex digest; pass --snapshot-sha256 instead"
        ) from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise SnapshotError(f"cannot read sidecar {side} (it must hold only the hex digest): {exc}") from exc
    if not _HEX64.fullmatch(text):
        raise SnapshotError(f"sidecar {side} is not 64 hex characters; it must hold only the hex digest")
    return text.lower()


def select_snapshot(cache_dir: Path, snapshot: Path | None, sha256: str | None) -> tuple[Path, str]:
    if snapshot is None:
        if sha256 is not None:
            raise SnapshotError("--snapshot-sha256 needs --snapshot")
        dated = [
            (d, p)
            for p in Path(cache_dir).glob("osv-pypi-*.zip")
            if p.is_file() and (d := _date_of(p.name)) is not None
        ]
        if not dated:
            raise SnapshotError(f"no snapshot in {cache_dir}; run `reachability db update` first")
        newest = max(dated)[1]
        return newest, _read_sidecar(newest)
    if sha256 is not None:
        return snapshot, sha256
    return snapshot, _read_sidecar(snapshot)
