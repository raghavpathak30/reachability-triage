import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from reachability.index.discovery import EXCLUDED_DIR_NAMES
from reachability.scan.inventory import ScanError
from reachability.scan.link import compute_link_edges
from reachability.scan.models import Gap
from reachability.scan.textsafe import strip_control_line
from reachability.scan.wheel_extract import preparse_error
from reachability.triage.index_adapter import IndexBuildError, RepoIndex, build_repo_index

# First path components of a wheel that never become part of the combined root.
SKIPPED_WHEEL_DIRS = frozenset({"tests", "test", "testing", "docs", "doc", "examples", "benchmarks"})


class CombinedIndexError(ScanError):
    pass


def _is_excluded(name: str) -> bool:
    return name in EXCLUDED_DIR_NAMES or name.endswith(".egg-info")


def _has_py(path: Path) -> bool:
    return any(True for _ in path.rglob("*.py"))


MAX_APP_FILES = 20_000
MAX_APP_BYTES = 200 * 1024 * 1024
MAX_APP_DEPTH = 32


class ScanInputBudgetError(ScanError):
    """The app directory is larger than the scan input budget (PHASE_APP_SCAN §2.8)."""


def check_app_input(app_dir: Path) -> dict[str, int]:
    """One pre-pass over the app walk; stops at the first limit exceeded.

    Counts every file visited outside excluded directories (any type, symlinks included),
    the bytes of `.py` files only, and the depth of the directories the walk descends into.
    """
    files = py_bytes = max_depth = 0
    stack: list[tuple[Path, int]] = [(app_dir, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue  # the real walk records the unreadable_path gap
        for e in entries:
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            if is_dir:
                if _is_excluded(e.name):
                    continue
                if depth + 1 > MAX_APP_DEPTH:
                    raise ScanInputBudgetError(
                        f"scan input exceeds the depth limit of {MAX_APP_DEPTH} directories: app/{Path(e.path).relative_to(app_dir).as_posix()}"
                    )
                max_depth = max(max_depth, depth + 1)
                stack.append((Path(e.path), depth + 1))
                continue
            files += 1
            if files > MAX_APP_FILES:
                raise ScanInputBudgetError(f"scan input exceeds the limit of {MAX_APP_FILES:,} files")
            if e.name.endswith(".py"):
                try:
                    py_bytes += e.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
                if py_bytes > MAX_APP_BYTES:
                    raise ScanInputBudgetError(
                        f"scan input exceeds the limit of {MAX_APP_BYTES // (1024 * 1024)} MB of .py files"
                    )
    return {"app_files_visited": files, "app_py_bytes": py_bytes, "app_max_depth": max_depth}


@dataclass
class AppFile:
    source: Path  # real file under the scan root
    rel_in_root: str  # path inside its import root (and inside the combined root)
    display: str  # path relative to the app dir, for output


def find_app_files(app_dir: Path, gaps: list[Gap]) -> list[AppFile]:
    """Walk app_dir; assign each .py file to its deepest import root.

    An import root is app_dir itself, or a directory with no `__init__.py`, no packaged
    ancestor below app_dir, and at least one direct child package.
    """
    files: list[tuple[Path, Path]] = []  # (path, import root dir)

    def is_root(d: Path, packaged: bool) -> bool:
        if d == app_dir:
            return True
        try:
            if packaged or (d / "__init__.py").is_file():
                return False
            children = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            return False
        for c in children:
            try:
                if c.is_dir(follow_symlinks=False) and (Path(c.path) / "__init__.py").is_file():
                    return True
            except OSError:
                continue  # an unreadable child is skipped here; walk() records its own Gap
        return False

    def walk(d: Path, root: Path, packaged: bool) -> None:
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
            # Checked here, under the guard: a listable but unsearchable dir raises on stat.
            child_packaged = packaged or (d / "__init__.py").is_file()
        except OSError as exc:
            gaps.append(Gap("unreadable_path", None, f"app/{d.relative_to(app_dir).as_posix()}: {type(exc).__name__}"))
            return
        for e in entries:
            p = Path(e.path)
            rel = p.relative_to(app_dir).as_posix()
            if e.is_symlink():
                gaps.append(Gap("skipped_symlink", None, f"app/{rel}"))
                continue
            if e.is_dir(follow_symlinks=False):
                if _is_excluded(e.name):
                    if e.name in ("build", "dist") and _has_py(p):
                        gaps.append(Gap("excluded_dir", None, f"app/{rel}: the index skips directories named {e.name!r}"))
                    continue
                new_root = p if is_root(p, child_packaged) else root
                walk(p, new_root, child_packaged)
            elif e.is_file(follow_symlinks=False) and e.name.endswith(".py"):
                files.append((p, root))

    walk(app_dir, app_dir, False)
    return [
        AppFile(p, p.relative_to(root).as_posix(), p.relative_to(app_dir).as_posix()) for p, root in files
    ]


@dataclass
class CombinedIndex:
    root: Path
    index: RepoIndex
    origin: dict[str, str]  # combined-relative posix path -> "app" or dist name
    display: dict[str, str]  # combined-relative posix path -> output path
    gaps: list[Gap] = field(default_factory=list)
    link_edges: list = field(default_factory=list)
    link_counts: dict[str, int] = field(default_factory=dict)
    link_seconds: float = 0.0
    link_files_parsed: int = 0
    link_files_skipped: int = 0

    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def rel(self, path: Path) -> str:
        return Path(path).relative_to(self.root).as_posix()

    def origin_of(self, path: Path) -> str:
        return self.origin.get(self.rel(path), "?")

    def display_path(self, path: Path) -> str:
        try:
            return self.display[self.rel(path)]
        except (ValueError, KeyError):
            return Path(path).name

    @property
    def app_modules(self) -> set[str]:
        return {m.dotted_name for m in self.index.report.modules if self.origin_of(m.file_path) == "app"}

    def module_origins(self) -> dict[str, str]:
        return {m.dotted_name: self.origin_of(m.file_path) for m in self.index.report.modules}


def _make_root(tmp_parent: Path | None) -> Path:
    root = Path(tempfile.mkdtemp(prefix="rscan-", dir=tmp_parent)).resolve()
    if any(part in ("test", "tests") for part in root.parts):
        shutil.rmtree(root, ignore_errors=True)
        raise CombinedIndexError(
            "combined index root path contains a 'test' or 'tests' component, which would mark every "
            "module as a test; set TMPDIR to a path without one"
        )
    return root


def _place(root: Path, rel: str, src: Path, origin: str, display: str, state: "CombinedIndex") -> None:
    dest = root / rel
    if rel.split("/")[0] == "src":
        state.gaps.append(Gap("excluded_dir", None, f"{display}: a top-level 'src' would change the index root"))
        return
    if rel in state.origin:
        state.gaps.append(
            Gap("collision", None, f"{display} collides with {state.display[rel]}; first kept")
        )
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    state.origin[rel] = origin
    state.display[rel] = display


def _wheel_first_component_skipped(first: str) -> bool:
    return first.endswith(".dist-info") or first.endswith(".data") or first in SKIPPED_WHEEL_DIRS


def wheel_dropped_dirs(tree: Path) -> list[str]:
    """Top-level wheel directories with Python files that the index would drop or misread."""
    out = []
    for d in sorted(tree.iterdir()):
        if d.is_dir() and not d.is_symlink() and (_is_excluded(d.name) or d.name == "src") and _has_py(d):
            out.append(d.name)
    return out


def wheel_top_level_files(tree: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for p in sorted(tree.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(tree).as_posix()
        first = rel.split("/")[0]
        if _wheel_first_component_skipped(first) or _is_excluded(first) or first == "src":
            continue
        if not rel.endswith(".py"):
            continue
        out.append((rel, p))
    return out


MAX_REBUILDS = 12
_INDEX_FAILURES = (IndexBuildError, RecursionError, MemoryError)


def _failure_name(exc: BaseException) -> str:
    cause = exc.__cause__
    return type(cause if cause is not None else exc).__name__


def _assemble(app_dir: Path, dists: dict[str, Path], tmp_parent: Path | None) -> CombinedIndex:
    """Copy app modules and the given dists into a fresh root and index it (may raise)."""
    root = _make_root(tmp_parent)
    gaps: list[Gap] = []
    state = CombinedIndex(root, None, {}, {}, gaps)  # type: ignore[arg-type]
    try:
        for af in find_app_files(Path(app_dir), gaps):
            try:
                err = preparse_error(af.source)
            except OSError as exc:
                err = type(exc).__name__
            if err is not None:
                gaps.append(Gap("unparsed_file", None, f"app/{af.display}: {err}"))
                continue
            _place(root, af.rel_in_root, af.source, "app", f"app/{af.display}", state)
        for dist in sorted(dists):
            for name in wheel_dropped_dirs(dists[dist]):
                gaps.append(Gap("excluded_dir", dist, f"{dist}/{name}: dropped from the combined index"))
            for rel, src in wheel_top_level_files(dists[dist]):
                _place(root, rel, src, dist, f"{dist}/{rel}", state)
        state.index = build_repo_index(root)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return state


def attach_links(state: CombinedIndex) -> None:
    """Run the link step; a failure becomes a Gap{link_error} and the scan has no link edges."""
    start = time.monotonic()
    try:
        result = compute_link_edges(state.index.report, state.index.symbol_index, state.index.edges)
        state.link_edges = list(result.edges)
        state.link_counts = dict(result.per_rule_counts)
        state.link_files_parsed = result.files_parsed
        state.link_files_skipped = result.files_skipped
    except Exception as exc:  # noqa: BLE001 - the link step must never end the scan
        state.link_edges = []
        state.link_counts = {}
        state.gaps.append(Gap("link_error", None, strip_control_line(f"link step: {type(exc).__name__}: {exc}")))
    state.link_seconds = time.monotonic() - start


def build_combined(
    app_dir: Path, dists: dict[str, Path], tmp_parent: Path | None = None
) -> CombinedIndex:
    state = _build_indexed(app_dir, dists, tmp_parent)
    attach_links(state)
    return state


def _build_indexed(
    app_dir: Path, dists: dict[str, Path], tmp_parent: Path | None = None
) -> CombinedIndex:
    """Combined index of the app plus every dist; a dist whose files break the index is dropped.

    On failure the dists are bisected (at most MAX_REBUILDS rebuilds); each failing or
    undecided dist becomes a Gap{dist_error} and the scan continues without it. An app
    that cannot be indexed on its own is a tool error.
    """
    try:
        return _assemble(app_dir, dists, tmp_parent)
    except _INDEX_FAILURES as first:
        first_name = _failure_name(first)
    rebuilds = 0

    def attempt(subset: list[str]) -> bool:
        nonlocal rebuilds
        rebuilds += 1
        try:
            _assemble(app_dir, {d: dists[d] for d in subset}, tmp_parent).close()
            return True
        except _INDEX_FAILURES:
            return False

    if not attempt([]):
        raise CombinedIndexError(f"the app cannot be indexed on its own ({first_name})")
    good: list[str] = []
    bad: list[tuple[str, str]] = []

    def search(cands: list[str]) -> None:
        if not cands:
            return
        if rebuilds >= MAX_REBUILDS - 1:  # keep one rebuild for the final index
            bad.extend((d, "undecided after the rebuild limit") for d in cands)
            return
        if attempt(good + cands):
            good.extend(cands)
            return
        if len(cands) == 1:
            bad.append((cands[0], f"{first_name} while indexing"))
            return
        mid = len(cands) // 2
        search(cands[:mid])
        search(cands[mid:])

    search(sorted(dists))
    state = _assemble(app_dir, {d: dists[d] for d in good}, tmp_parent)
    for dist, why in sorted(bad):
        state.gaps.append(Gap("dist_error", dist, f"{dist}: dropped from the combined index ({why})"))
    return state
