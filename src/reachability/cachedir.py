from collections.abc import Mapping
from pathlib import Path

APP_DIR = "reachability"


def default_cache_dir(env: Mapping[str, str], platform: str, home: Path) -> Path:
    if platform == "darwin":
        base = home / "Library" / "Caches"
    elif platform == "win32":
        local = env.get("LOCALAPPDATA")
        base = Path(local) if local else home / "AppData" / "Local"
    else:
        xdg = env.get("XDG_CACHE_HOME", "")
        base = Path(xdg) if xdg and Path(xdg).is_absolute() else home / ".cache"
    return base / APP_DIR
