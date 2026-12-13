import os
from pathlib import Path

from reachability.cachedir import default_cache_dir

HOME = Path("/home/u")


def test_linux_xdg_absolute():
    assert default_cache_dir({"XDG_CACHE_HOME": "/x/c"}, "linux", HOME) == Path("/x/c/reachability")


def test_linux_relative_xdg_ignored():
    assert default_cache_dir({"XDG_CACHE_HOME": "rel"}, "linux", HOME) == HOME / ".cache" / "reachability"


def test_linux_default_home_cache():
    assert default_cache_dir({}, "linux", HOME) == HOME / ".cache" / "reachability"


def test_macos():
    assert default_cache_dir({}, "darwin", HOME) == HOME / "Library" / "Caches" / "reachability"


def test_windows():
    assert default_cache_dir({"LOCALAPPDATA": "C:/L"}, "win32", HOME) == Path("C:/L/reachability")
    assert default_cache_dir({}, "win32", HOME) == HOME / "AppData" / "Local" / "reachability"


def test_conftest_redirects_user_cache(tmp_path):
    assert Path(os.environ["XDG_CACHE_HOME"]).is_absolute()
    assert not str(default_cache_dir(os.environ, "linux", Path("/nonexistent"))).startswith(str(Path.home() / ".cache"))
