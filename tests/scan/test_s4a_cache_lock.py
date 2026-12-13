import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from reachability import cachelock, cli
from reachability.cachelock import CacheLockError, exclusive, shared
from reachability.scan.inventory import ScanError

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))

TRY_EXCLUSIVE = (
    "import sys\n"
    "from reachability.cachelock import exclusive, CacheLockError\n"
    "try:\n"
    "    with exclusive(sys.argv[1]):\n"
    "        print('got')\n"
    "except CacheLockError as e:\n"
    "    print('busy')\n"
)

HOLD_SHARED = (
    "import sys, time\n"
    "from reachability.cachelock import shared\n"
    "with shared(sys.argv[1]) as locked:\n"
    "    print('ready' if locked else 'unlocked', flush=True)\n"
    "    time.sleep(60)\n"
)


def _try_exclusive(cache):
    p = subprocess.run([sys.executable, "-c", TRY_EXCLUSIVE, str(cache)], env=ENV, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def test_two_scans_share(tmp_path):
    with shared(tmp_path) as a, shared(tmp_path) as b:
        assert a is True and b is True


def test_shared_does_not_create_cache_dir(tmp_path):
    missing = tmp_path / "nope"
    with shared(missing) as locked:
        assert locked is False
    assert not missing.exists()


def test_exclusive_refused_while_shared_second_process(tmp_path):
    with shared(tmp_path):
        assert _try_exclusive(tmp_path) == "busy"
    assert _try_exclusive(tmp_path) == "got"


def test_exclusive_refused_in_process_while_shared(tmp_path):
    with shared(tmp_path):
        with pytest.raises(CacheLockError, match="running"):
            with exclusive(tmp_path):
                pass


def test_lock_released_when_holder_killed(tmp_path):
    holder = subprocess.Popen([sys.executable, "-c", HOLD_SHARED, str(tmp_path)], env=ENV,
                              stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "ready"
        assert _try_exclusive(tmp_path) == "busy"
        holder.kill()
        holder.wait(timeout=30)
        assert _try_exclusive(tmp_path) == "got"
    finally:
        holder.kill()
        holder.wait()


def test_read_only_cache_scan_runs_unlocked(tmp_path, monkeypatch):
    def denied(*a, **k):
        raise PermissionError("read-only")

    monkeypatch.setattr(cachelock.os, "open", denied)
    with shared(tmp_path) as locked:
        assert locked is False


def test_scan_holds_lock_until_run_scan_returns(tmp_path, monkeypatch):
    seen = {}

    def fake(*a, **k):
        try:
            with exclusive(tmp_path):
                seen["during"] = "got"
        except CacheLockError:
            seen["during"] = "busy"
        raise ScanError("stop")

    monkeypatch.setattr(cli, "run_scan", fake)
    cli.main(["scan", str(tmp_path), "--snapshot", "x/osv-pypi-2026-11-12.zip", "--snapshot-sha256", "a" * 64,
              "--cache-dir", str(tmp_path)])
    assert seen["during"] == "busy"
    with exclusive(tmp_path):
        pass


def test_no_fcntl_scan_runs_clear_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(cachelock, "fcntl", None)
    with shared(tmp_path) as locked:
        assert locked is False
    with pytest.raises(CacheLockError, match="locking"):
        with exclusive(tmp_path):
            pass
