import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from reachability.cachelock import exclusive

_ENTRY = re.compile(r".+-[0-9a-f]{64}-r[0-9]+", re.ASCII)
_DIFF = re.compile(r"[0-9a-fA-F]{4,64}\.diff", re.ASCII)


@dataclass(frozen=True)
class ClearCounts:
    wheels: int
    diffs: int


def _is_real_dir(path: str) -> bool:
    return stat.S_ISDIR(os.lstat(path).st_mode)


def _is_real_file(path: str) -> bool:
    return stat.S_ISREG(os.lstat(path).st_mode)


def _clear_wheels(cache_dir: Path) -> int:
    removed = 0
    for name in sorted(os.listdir(cache_dir)):
        path = os.path.join(cache_dir, name)
        if not _ENTRY.fullmatch(name) or not _is_real_dir(path):
            continue
        # COMPLETE goes first so an interrupted removal leaves no entry that passes the entry check.
        try:
            os.unlink(os.path.join(path, "COMPLETE"))
        except FileNotFoundError:
            pass
        shutil.rmtree(path)
        removed += 1
    return removed


def _subdirs(path: str) -> list[str]:
    return [n for n in sorted(os.listdir(path)) if _is_real_dir(os.path.join(path, n))]


def _rmdir_if_empty(path: str) -> None:
    try:
        os.rmdir(path)
    except OSError:
        pass


def _clear_diffs(cache_dir: Path) -> int:
    root = os.path.join(cache_dir, "fix-commits")
    if not os.path.lexists(root) or not _is_real_dir(root):
        return 0
    removed = 0
    for owner in _subdirs(root):
        owner_path = os.path.join(root, owner)
        before = removed
        for repo in _subdirs(owner_path):
            repo_path = os.path.join(owner_path, repo)
            hit = False
            for name in sorted(os.listdir(repo_path)):
                path = os.path.join(repo_path, name)
                if _DIFF.fullmatch(name) and _is_real_file(path):
                    os.unlink(path)
                    removed += 1
                    hit = True
            if hit:
                _rmdir_if_empty(repo_path)
        if removed > before:
            _rmdir_if_empty(owner_path)
    if removed:
        _rmdir_if_empty(root)
    return removed


def clear_cache(cache_dir: Path) -> ClearCounts:
    cache_dir = Path(cache_dir)
    if not cache_dir.is_dir() or not any(cache_dir.iterdir()):
        return ClearCounts(0, 0)
    with exclusive(cache_dir):
        return ClearCounts(_clear_wheels(cache_dir), _clear_diffs(cache_dir))
