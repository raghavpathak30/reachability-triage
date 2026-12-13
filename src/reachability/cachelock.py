import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:  # platform without fcntl: scans run unlocked, `cache clear` refuses
    fcntl = None

LOCK_NAME = ".lock"


class CacheLockError(RuntimeError):
    pass


def _open_lock(cache_dir: Path) -> int | None:
    path = os.path.join(cache_dir, LOCK_NAME)
    for flags in (os.O_RDWR | os.O_CREAT, os.O_RDONLY):
        try:
            return os.open(path, flags, 0o644)
        except OSError:
            continue
    return None


@contextmanager
def shared(cache_dir: Path, *, create: bool = False) -> Iterator[bool]:
    """Hold a shared lock on the cache's lock file; yield False when none could be taken."""
    if create:
        try:
            Path(cache_dir).mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
    fd = _open_lock(cache_dir) if fcntl is not None else None
    locked = False
    if fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            locked = True
        except OSError:
            os.close(fd)
            fd = None
    try:
        yield locked
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def exclusive(cache_dir: Path) -> Iterator[None]:
    """Take the lock exclusively without waiting; raise CacheLockError when busy or unavailable."""
    if fcntl is None:
        raise CacheLockError("file locking is not available on this platform, so no scan can be ruled out")
    fd = _open_lock(cache_dir)
    if fd is None:
        raise CacheLockError(f"cannot open the lock file in {cache_dir}, so a running scan cannot be ruled out")
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CacheLockError("a scan is running and holds the cache lock; nothing was deleted") from exc
        except OSError as exc:
            raise CacheLockError(f"cannot lock {cache_dir}: {exc}") from exc
        yield
    finally:
        os.close(fd)
