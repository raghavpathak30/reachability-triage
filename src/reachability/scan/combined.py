import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TypeVar

from reachability.index.discovery import EXCLUDED_DIR_NAMES, import_rank, module_name
from reachability.scan.inventory import ScanError
from reachability.scan.link import compute_link_edges
from reachability.scan.models import Gap
from reachability.scan.textsafe import strip_control_line
from reachability.scan.wheel_extract import preparse_error
from reachability.triage.index_adapter import RepoIndex, build_repo_index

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
    index_errors: dict[str, str] = field(default_factory=dict)  # dist -> why it could not be indexed
    app_index_errors: int = 0  # app files that could not be indexed
    duplicate_names: int = 0  # module names that more than one file has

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


@dataclass(frozen=True)
class _File:
    rel: str  # path inside the combined root
    source: Path
    origin: str  # "app" or the dist name
    display: str


def _select_files(files: list[_File], gaps: list[Gap]) -> tuple[list[_File], int]:
    """The files that get a place in the combined root, and how many module names had several files.

    The same path twice: the first is kept. Two paths with one module name: the one Python would
    import is kept, the app's before a wheel's (DECISIONS §42 item 2).
    """
    placed: dict[str, _File] = {}
    by_name: dict[str, list[_File]] = {}
    for f in files:
        parts = f.rel.split("/")
        if parts[0] == "src":
            gaps.append(Gap("excluded_dir", None, f"{f.display}: a top-level 'src' would change the index root"))
            continue
        if f.rel in placed:
            gaps.append(Gap("collision", None, f"{f.display} collides with {placed[f.rel].display}; first kept"))
            continue
        placed[f.rel] = f
        if not any(_is_excluded(d) for d in parts[:-1]):  # the index never reads the others
            by_name.setdefault(module_name(PurePosixPath(f.rel))[0], []).append(f)
    duplicates = 0
    for name, same in by_name.items():
        if len(same) == 1:
            continue
        duplicates += 1

        def rank(f: _File) -> tuple:
            misnamed, is_module = import_rank(PurePosixPath(f.rel), name, module_name(PurePosixPath(f.rel))[1])
            return misnamed, f.origin != "app", is_module, f.rel

        winner = min(same, key=rank)
        for f in same:
            if f is winner:
                continue
            del placed[f.rel]
            dist = None if f.origin == "app" else f.origin
            kind = "collision" if rank(f)[0] else "shadowed_module"
            gaps.append(Gap(kind, dist, f"{f.display}: module {name!r} is {winner.display}; this file is not analysed"))
    return list(placed.values()), duplicates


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


class _IndexFailed(Exception):
    """One index attempt failed; the message is the exception class and text, without the temp root."""


MAX_ERROR_CHARS = 300


def _describe(exc: BaseException, root: Path | None = None, display: dict[str, str] | None = None) -> str:
    cause = exc.__cause__ if exc.__cause__ is not None else exc
    # an OSError's text names a local path; its strerror does not
    text = (cause.strerror or "") if isinstance(cause, OSError) else str(cause)
    if root is not None:
        shown = display or {}
        text = re.sub(re.escape(str(root)) + r"/?([^\s:'\"]*)", lambda m: shown.get(m.group(1), m.group(1)), text)
    text = strip_control_line(" ".join(text.split()))
    if len(text) > MAX_ERROR_CHARS:
        text = text[:MAX_ERROR_CHARS] + "..."
    return f"{type(cause).__name__}: {text}" if text else type(cause).__name__


def _assemble(files: list[_File], tmp_parent: Path | None) -> CombinedIndex:
    """Copy the files into a fresh root and index it; any failure is an _IndexFailed."""
    root = _make_root(tmp_parent)
    state = CombinedIndex(root, None, {}, {})  # type: ignore[arg-type]
    try:
        placed, state.duplicate_names = _select_files(files, state.gaps)
        for f in placed:
            state.origin[f.rel] = f.origin
            state.display[f.rel] = f.display
            dest = root / f.rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f.source, dest)
        state.index = build_repo_index(root)
    except Exception as exc:
        shutil.rmtree(root, ignore_errors=True)
        raise _IndexFailed(_describe(exc, root, state.display)) from exc
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return state


def _app_files(app_dir: Path, gaps: list[Gap]) -> list[_File]:
    out = []
    for af in find_app_files(app_dir, gaps):
        try:
            err = preparse_error(af.source)
        except OSError as exc:
            err = type(exc).__name__
        if err is not None:
            gaps.append(Gap("unparsed_file", None, f"app/{af.display}: {err}"))
            continue
        out.append(_File(af.rel_in_root, af.source, "app", f"app/{af.display}"))
    return out


def _dist_files(dist: str, tree: Path, gaps: list[Gap]) -> list[_File]:
    for name in wheel_dropped_dirs(tree):
        gaps.append(Gap("excluded_dir", dist, f"{dist}/{name}: dropped from the combined index"))
    return [_File(rel, src, dist, f"{dist}/{rel}") for rel, src in wheel_top_level_files(tree)]


_Unit = TypeVar("_Unit", str, _File)


def _isolate(
    units: list[_Unit], alone: Callable[[_Unit], CombinedIndex], together: Callable[[list[_Unit]], CombinedIndex]
) -> tuple[CombinedIndex, dict[_Unit, str]]:
    """The index of every unit that can be indexed, and the error of each one that cannot.

    Each unit is tried alone first. If the rest still fails together, the first unit that breaks
    the build is found by halving and dropped, until the build works.
    """
    bad: dict[_Unit, str] = {}
    for u in units:
        try:
            alone(u).close()
        except _IndexFailed as exc:
            bad[u] = str(exc)
    good = [u for u in units if u not in bad]
    while True:
        try:
            return together(good), bad
        except _IndexFailed as exc:
            if not good:
                raise CombinedIndexError(f"the app cannot be indexed on its own ({exc})") from exc
            error = str(exc)
        works, fails = 0, len(good)  # good[:works] builds (or is empty), good[:fails] does not
        while fails - works > 1:
            mid = (works + fails) // 2
            try:
                together(good[:mid]).close()
                works = mid
            except _IndexFailed as exc:
                fails, error = mid, str(exc)
        bad[good.pop(fails - 1)] = error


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
    """Combined index of the app plus every dist that can be indexed (DECISIONS §42 item 4).

    A dist, or a file of the app, whose indexing fails becomes a Gap{index_error}; everything
    else is still indexed. Only an index that fails with no file at all is a tool error.
    """
    gaps: list[Gap] = []
    app = _app_files(Path(app_dir), gaps)
    by_dist: dict[str, list[_File]] = {}
    errors: dict[str, str] = {}
    for dist in sorted(dists):
        try:
            by_dist[dist] = _dist_files(dist, dists[dist], gaps)
        except OSError as exc:
            errors[dist] = _describe(exc)
    bad_files: dict[_File, str] = {}

    def with_app(names: list[str]) -> CombinedIndex:
        return _assemble([*app, *(f for n in names for f in by_dist[n])], tmp_parent)

    try:
        state = with_app(list(by_dist))
    except _IndexFailed:
        try:
            with_app([]).close()
        except _IndexFailed:
            base, bad_files = _isolate(
                app, lambda f: _assemble([f], tmp_parent), lambda files: _assemble(files, tmp_parent)
            )
            base.close()
            app = [f for f in app if f not in bad_files]
        state, failed = _isolate(list(by_dist), lambda d: _assemble(by_dist[d], tmp_parent), with_app)
        errors.update(failed)
    for f, why in bad_files.items():
        gaps.append(Gap("index_error", None, f"{f.display}: {why}"))
    for dist, why in sorted(errors.items()):
        gaps.append(Gap("index_error", dist, f"{dist}: {why}"))
    state.gaps[:0] = gaps
    state.index_errors = dict(sorted(errors.items()))
    state.app_index_errors = len(bad_files)
    return state
