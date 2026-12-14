"""Lockfile discovery and dependency inventory (unit A1a).

Reads text files only. Nothing scanned is built, installed or imported.
"""

from __future__ import annotations

import codecs
import logging
import os
import re
import shlex
import stat
import tomllib
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path

from packaging.markers import Marker, UndefinedComparison, UndefinedEnvironmentName
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from reachability.scan.target import (
    DEFAULT_TARGET,
    TargetPython,
    default_target,
    explicit_target,
    target_from_constraint,
)

logger = logging.getLogger(__name__)

MAX_LOCKFILE_BYTES = 5 * 1024 * 1024
MAX_INCLUDE_DEPTH = 32

HINT = (
    "We need exact versions and never run a resolver. Create a lockfile where you "
    "run the app, then scan again: `uv lock` (uv), `poetry lock` (Poetry), or "
    "`pip freeze > requirements.txt` run inside the environment you deploy."
)


# The default target; a scan's own one is Inventory.target.
TARGET_ENV = DEFAULT_TARGET.name
MARKER_ENV: dict[str, str] = DEFAULT_TARGET.marker_env
_MARKER_KEYS = frozenset(MARKER_ENV) | {"extra"}


class ScanError(Exception):
    """Base class for named scan errors."""


class ScanRootError(ScanError):
    pass


class LockfileParseError(ScanError):
    pass


class UvLockFormatError(ScanError):
    pass


class UvLockRootError(ScanError):
    pass


class UvLockResolutionError(ScanError):
    pass


class MemberOptionError(ScanError):
    pass


class Status(str, Enum):
    PINNED = "pinned"
    UNPINNED = "unpinned"
    UNSUPPORTED = "unsupported"
    MARKER_SKIPPED = "marker_skipped"


@dataclass(frozen=True)
class InventoryEntry:
    dist: str | None
    version: str | None
    status: Status
    source_file: str
    line: int | None = None
    groups: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class SkippedItem:
    kind: str
    path: str
    source_file: str | None
    line: int | None
    detail: str


@dataclass(frozen=True)
class Inventory:
    root: str
    lockfile: str | None
    entries: tuple[InventoryEntry, ...]
    skipped: tuple[SkippedItem, ...]
    hint: str | None
    notes: tuple[str, ...] = ()
    app_root: str | None = None
    member: str | None = None
    # uv.lock only: dist -> its direct dependencies, over the edges the walk from the root follows (§34 item 3c)
    dependency_graph: dict[str, tuple[str, ...]] | None = None
    target: TargetPython = DEFAULT_TARGET


_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MARKER_WORDS = frozenset({"and", "or", "in", "not"})


def _marker_variables(marker: Marker) -> set[str]:
    """Every variable name in the marker, read from its public string form.

    The serializer quotes values so that a literal never reads as a name; drop the literals first.
    """
    text = _QUOTED.sub(" ", str(marker))
    return {name for name in _IDENT.findall(text) if name not in _MARKER_WORDS}


MARKER_TOO_DEEP = "marker is nested too deeply"


def _marker_applies_unguarded(
    marker: Marker | None, target: TargetPython = DEFAULT_TARGET
) -> tuple[bool, tuple[str, ...]]:
    """`marker_applies` without the RecursionError mapping; callers choose the policy."""
    if marker is None:
        return True, ()
    unmapped = sorted(_marker_variables(marker) - _MARKER_KEYS)
    if unmapped:
        return True, (f"marker uses unmapped key {unmapped[0]}; kept",)
    env = dict(target.marker_env, extra="")
    try:
        return marker.evaluate(env), ()
    except (UndefinedComparison, UndefinedEnvironmentName, ValueError) as exc:
        return True, (f"marker could not be evaluated ({exc}); kept",)


def marker_applies(marker: Marker | None, target: TargetPython = DEFAULT_TARGET) -> tuple[bool, tuple[str, ...]]:
    """Evaluate `marker` for the target. Unmapped keys keep the entry, with a note.

    A marker too deep to walk raises LockfileParseError (the lockfile policy). A
    requirements line instead becomes `unsupported`, see `_parse_requirement_line`.
    """
    try:
        return _marker_applies_unguarded(marker, target)
    except RecursionError as exc:
        raise LockfileParseError(MARKER_TOO_DEEP) from exc


_COMMENT_LINE = re.compile(r"\s*#")
_INLINE_COMMENT = re.compile(r"(^|\s+)#.*$")
_PER_REQ_SPLIT = re.compile(r"\s--")


def _read_text(path: Path, rel: str) -> str:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise LockfileParseError(f"cannot read {rel}: {exc}") from exc
    if data.startswith(codecs.BOM_UTF8):
        encoding = "utf-8-sig"
    elif data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    else:
        encoding = "utf-8"
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as exc:
        raise LockfileParseError(f"cannot decode {rel} as {encoding}: {exc}") from exc


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join `\\` continuations the way pip does; line number is the first physical line."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for n, line in enumerate(lines, start=1):
        is_comment = bool(_COMMENT_LINE.match(line))
        if is_comment or not line.endswith("\\"):
            if parts:
                parts.append("" if is_comment else line)
                out.append((start, "".join(parts)))
                parts = []
            else:
                out.append((n, "" if is_comment else line))
        else:
            if not parts:
                start = n
            parts.append(line[:-1])
    if parts:
        out.append((start, "".join(parts)))
    return out


_URL_LIKE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://|file:)")
_PATH_LIKE = ("./", "../", "/", "~", ".\\")
_LEADING_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_EQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*={2,3}\s*([^\s;,]+)")
_SHORT_VALUE_OPTIONS = ("-r", "-i", "-f", "-c", "-e")


def _split_option(line: str) -> tuple[str, str | None] | None:
    """Return (option, value) for a whole-line option, else None.

    Accepts `--opt=V`, `--opt V`, `-xV` and `-x V`.
    """
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
    if not tokens:
        return None
    first = tokens[0]
    if first.startswith("--"):
        if "=" in first:
            name, _, value = first.partition("=")
            return name, value
        return first, " ".join(tokens[1:]) if len(tokens) > 1 else None
    if first.startswith("-"):
        if len(first) > 2 and first[:2] in _SHORT_VALUE_OPTIONS:
            return first[:2], first[2:]
        return first, " ".join(tokens[1:]) if len(tokens) > 1 else None
    return None


def _unsupported(rel: str, lineno: int, raw: str, why: str, dist: str | None = None) -> InventoryEntry:
    return InventoryEntry(
        dist=dist,
        version=None,
        status=Status.UNSUPPORTED,
        source_file=rel,
        line=lineno,
        notes=(why, f"raw: {raw}"),
    )


def _parse_requirement_line(line: str, rel: str, lineno: int, target: TargetPython) -> InventoryEntry:
    if line.startswith("-"):
        opt = _split_option(line)
        name = opt[0] if opt else line
        return _unsupported(rel, lineno, line, f"unsupported option {name}")
    req_text, *rest = _PER_REQ_SPLIT.split(line, maxsplit=1)
    req_text = req_text.strip()
    hashes: list[str] = []
    if rest:
        for m in re.finditer(r"--hash(?:=|\s+)(\S+)", "--" + rest[0]):
            hashes.append(m.group(1))
    if _URL_LIKE.match(req_text) or req_text.startswith(_PATH_LIKE) or re.match(
        r"^(git|hg|svn|bzr)\+", req_text
    ):
        return _unsupported(rel, lineno, line, "URL, VCS or path requirement")
    try:
        req = Requirement(req_text)
        applies, marker_notes = _marker_applies_unguarded(req.marker, target)
    except RecursionError:
        # One line only: it becomes unsupported and the scan continues (DECISIONS §27).
        name = _LEADING_NAME.match(req_text)
        return _unsupported(
            rel, lineno, line, MARKER_TOO_DEEP, canonicalize_name(name.group(1)) if name else None
        )
    except ValueError as exc:  # InvalidRequirement and a bare ValueError alike
        salvage = _EQ_PIN.match(req_text)
        # packaging 26.4 refuses a marker nested past 200 levels with this message, after it has accepted the version.
        if salvage and str(exc).startswith("Marker expression is nested"):
            return _unsupported(rel, lineno, line, MARKER_TOO_DEEP, canonicalize_name(salvage.group(1)))
        if salvage:
            return _unsupported(
                rel,
                lineno,
                line,
                f"version {salvage.group(3)!r} is not valid PEP 440",
                canonicalize_name(salvage.group(1)),
            )
        return _unsupported(rel, lineno, line, f"invalid requirement: {exc}")
    dist = canonicalize_name(req.name)
    notes: list[str] = []
    if req.extras:
        notes.append("extras: " + ",".join(sorted(req.extras)))
    notes.extend(marker_notes)
    if req.url:
        notes.append("direct URL requirement")
        return InventoryEntry(
            dist=dist,
            version=None,
            status=Status.UNSUPPORTED if applies else Status.MARKER_SKIPPED,
            source_file=rel,
            line=lineno,
            hashes=tuple(hashes),
            notes=tuple(notes) + (f"raw: {line}",),
        )
    specs = list(req.specifier)
    status = Status.UNPINNED
    version: str | None = None
    if len(specs) == 1 and specs[0].operator == "===":
        status = Status.UNSUPPORTED
        notes.append("=== arbitrary equality is not supported")
    elif len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version:
        try:
            Version(specs[0].version)
        except (InvalidVersion, ValueError):
            status = Status.UNSUPPORTED
            notes.append(f"version {specs[0].version!r} is not valid PEP 440")
        else:
            status = Status.PINNED
            version = specs[0].version
    if not applies:
        notes.append(f"marker false for {target.name}: {req.marker}")
        status = Status.MARKER_SKIPPED
    return InventoryEntry(
        dist=dist,
        version=version,
        status=status,
        source_file=rel,
        line=lineno,
        hashes=tuple(hashes),
        notes=tuple(notes),
    )


_TAINT_OPTIONS = frozenset(
    {"-i", "--index-url", "--pypi-url", "--extra-index-url", "--no-index", "-f", "--find-links"}
)

# Long options pip accepts in a requirements file, from pip 25.1.1
# (pip/_internal/req/req_file.py SUPPORTED_OPTIONS + SUPPORTED_OPTIONS_REQ, defined in
# cli/cmdoptions.py). pip's optparse accepts any unique prefix of these.
_PIP_LONG_OPTIONS = (
    "--config-settings",
    "--constraint",
    "--editable",
    "--extra-index-url",
    "--find-links",
    "--global-option",
    "--hash",
    "--index-url",
    "--no-binary",
    "--no-index",
    "--only-binary",
    "--pre",
    "--prefer-binary",
    "--pypi-url",
    "--require-hashes",
    "--requirement",
    "--trusted-host",
    "--use-feature",
)


def _resolve_option(name: str) -> str:
    """Resolve an abbreviated long option the way optparse does.

    Exact match wins; a unique prefix resolves to that option; an ambiguous prefix
    resolves to a taint option if any candidate is one (conservative), else is left as is.
    """
    if not name.startswith("--") or name in _PIP_LONG_OPTIONS:
        return name
    candidates = [o for o in _PIP_LONG_OPTIONS if o.startswith(name)]
    if len(candidates) == 1:
        return candidates[0]
    for c in candidates:
        if c in _TAINT_OPTIONS:
            return c
    return name


_INCLUDE_OPTIONS = frozenset({"-r", "--requirement"})


def _check_path(root: Path, lexical: Path) -> tuple[Path | None, str | None, str]:
    try:
        return _check_path_unguarded(root, lexical)
    except (OSError, ValueError) as exc:
        return None, "include_missing", f"{type(exc).__name__}: cannot check path"


def _resolve_inside(root: Path, lexical: Path) -> tuple[Path | None, str | None, str]:
    """Return (resolved, None, "") if `lexical` exists strictly inside `root` with no symlink.

    `lexical` is already normalised and absolute. A symlink (the path itself or any
    directory component) and a path outside `root` are refused.
    """
    if not lexical.is_relative_to(root):
        return None, "include_outside_root", "path is outside the scan root"
    if lexical.is_symlink():
        return None, "symlink", "symlinks are never followed"
    try:
        resolved = lexical.resolve(strict=True)
    except FileNotFoundError:
        return None, "include_missing", "file does not exist"
    except (OSError, RuntimeError):
        return None, "symlink", "symlink loop or unresolvable path"
    if resolved != lexical:
        return None, "symlink", "a path component is a symlink; not followed"
    if not resolved.is_relative_to(root):
        return None, "include_outside_root", "resolves outside the scan root"
    return resolved, None, ""


def _check_path_unguarded(root: Path, lexical: Path) -> tuple[Path | None, str | None, str]:
    """Return (resolved, None, "") if safe to open, else (None, kind, detail).

    On top of `_resolve_inside`, a non-regular file and a file over
    MAX_LOCKFILE_BYTES are refused without being opened.
    """
    resolved, kind, detail = _resolve_inside(root, lexical)
    if resolved is None:
        return None, kind, detail
    try:
        st = os.stat(resolved)
    except OSError as exc:
        return None, "include_missing", f"cannot stat: {exc}"
    if not stat.S_ISREG(st.st_mode):
        return None, "not_regular_file", "not a regular file; not opened"
    if st.st_size > MAX_LOCKFILE_BYTES:
        return None, "too_large", f"{st.st_size} bytes exceeds {MAX_LOCKFILE_BYTES}"
    return resolved, None, ""


def _check_dir(root: Path, rel: str, member: str = "") -> str:
    """Validate a workspace member directory; return its POSIX path relative to `root`."""

    def refuse(reason: str) -> UvLockRootError:
        return UvLockRootError(f"uv workspace member {member!r} path {rel!r}: {reason}")

    try:
        if not rel:
            raise refuse("path is empty")
        if rel.startswith(("/", "\\")) or os.path.isabs(rel):
            raise refuse("path is absolute")
        if ".." in rel.replace("\\", "/").split("/"):
            raise refuse("path has a '..' component")
        lexical = Path(os.path.normpath(root / rel))
        resolved, _, detail = _resolve_inside(root, lexical)
        if resolved is None:
            raise refuse(detail)
        if not stat.S_ISDIR(os.stat(resolved).st_mode):
            raise refuse("not a directory")
        return resolved.relative_to(root).as_posix()
    except (OSError, ValueError) as exc:
        raise refuse(f"{type(exc).__name__}: cannot check path") from exc


class _RequirementsTree:
    def __init__(self, root: Path, target: TargetPython) -> None:
        self.root = root
        self.target = target
        self.entries: list[InventoryEntry] = []
        self.taints: list[str] = []
        self.skipped: list[SkippedItem] = []
        self._active: list[Path] = []
        self._done: set[Path] = set()

    def parse(self, path: Path) -> None:
        rel = path.relative_to(self.root).as_posix()
        if len(self._active) > MAX_INCLUDE_DEPTH:
            raise LockfileParseError(f"include depth exceeds {MAX_INCLUDE_DEPTH} at {rel}")
        self._active.append(path)
        for lineno, raw in _logical_lines(_read_text(path, rel)):
            line = _INLINE_COMMENT.sub("", raw).strip()
            if not line:
                continue
            if line.startswith("-"):
                opt = _split_option(line)
                if opt:
                    opt = (_resolve_option(opt[0]), opt[1])
                if opt and opt[0] in _TAINT_OPTIONS:
                    self.taints.append(f"{opt[0]} at {rel}:{lineno}")
                    continue
                if opt and opt[0] in _INCLUDE_OPTIONS and opt[1]:
                    self._include(path, rel, lineno, opt[1])
                    continue
            self.entries.append(_parse_requirement_line(line, rel, lineno, self.target))
        self._active.pop()
        self._done.add(path)

    def _include(self, including: Path, rel: str, lineno: int, value: str) -> None:
        lexical = Path(os.path.normpath(including.parent / value))
        resolved, kind, detail = _check_path(self.root, lexical)
        if resolved is None:
            self.skipped.append(SkippedItem(kind or "include_missing", value, rel, lineno, detail))
            return
        if resolved in self._active:
            self.skipped.append(SkippedItem("include_cycle", value, rel, lineno, "include cycle; not followed"))
            return
        if resolved in self._done:
            return
        self.parse(resolved)


def _apply_taint(entries: list[InventoryEntry], taints: list[str]) -> list[InventoryEntry]:
    if not taints:
        return entries
    out = []
    for e in entries:
        if e.dist is None:
            out.append(e)
            continue
        notes = e.notes + (f"original status: {e.status.value}", "package source changed by " + "; ".join(taints))
        out.append(replace(e, status=Status.UNSUPPORTED, notes=notes))
    return out


def _load_toml(path: Path, rel: str) -> dict:
    text = _read_text(path, rel)
    try:
        return tomllib.loads(text)
    except RecursionError as exc:
        raise LockfileParseError(f"cannot parse {rel} as TOML: nested too deeply") from exc
    except tomllib.TOMLDecodeError as exc:
        raise LockfileParseError(f"cannot parse {rel} as TOML: {exc}") from exc


def _parse_marker_string(text: str, rel: str) -> Marker:
    try:
        return Marker(text)
    except RecursionError as exc:
        raise LockfileParseError(f"invalid marker in {rel}: nested too deeply") from exc
    except ValueError as exc:  # InvalidMarker and a bare ValueError alike
        raise LockfileParseError(f"invalid marker in {rel}: {text!r}: {exc}") from exc


def _version_status(version: object) -> tuple[Status, str | None, str | None]:
    """(status, version, note) for a lock-file version value."""
    if not isinstance(version, str) or not version:
        return Status.UNSUPPORTED, None, "no version in lock"
    try:
        Version(version)
    except (InvalidVersion, ValueError):
        return Status.UNSUPPORTED, version, f"version {version!r} is not valid PEP 440"
    return Status.PINNED, version, None


def _shape_error(rel: str, where: str, expected: str, value: object) -> LockfileParseError:
    return LockfileParseError(f"{rel}: {where} must be {expected}, got {type(value).__name__}")


def _check_str_list(rel: str, where: str, value: object) -> None:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise _shape_error(rel, where, "a list of strings", value)


def _package_tables(data: dict, rel: str) -> list[dict]:
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise _shape_error(rel, "'package'", "a list of tables", packages)
    for i, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise _shape_error(rel, f"package #{i + 1}", "a table", pkg)
        where = f"package #{i + 1}"
        for field in ("name", "version"):
            if field in pkg and not isinstance(pkg[field], str):
                raise _shape_error(rel, f"{where} field {field!r}", "a string", pkg[field])
        if "source" in pkg and not isinstance(pkg["source"], dict):
            raise _shape_error(rel, f"{where} field 'source'", "a table", pkg["source"])
    return packages


def _check_poetry_shapes(packages: list[dict], rel: str) -> None:
    for i, pkg in enumerate(packages):
        where = f"package #{i + 1}"
        if "groups" in pkg:
            _check_str_list(rel, f"{where} field 'groups'", pkg["groups"])
        source = pkg.get("source")
        if isinstance(source, dict) and "type" in source and not isinstance(source["type"], str):
            raise _shape_error(rel, f"{where} field 'source.type'", "a string", source["type"])
        if "category" in pkg and not isinstance(pkg["category"], str):
            raise _shape_error(rel, f"{where} field 'category'", "a string", pkg["category"])
        markers = pkg.get("markers")
        if markers is not None:
            if isinstance(markers, dict):
                for g, text in markers.items():
                    if not isinstance(text, str):
                        raise _shape_error(rel, f"{where} markers[{g!r}]", "a string", text)
            elif not isinstance(markers, str):
                raise _shape_error(rel, f"{where} field 'markers'", "a string or table", markers)


def _check_uv_edges(rel: str, where: str, edges: object) -> None:
    if not isinstance(edges, list):
        raise _shape_error(rel, where, "a list of tables", edges)
    for j, edge in enumerate(edges):
        ewhere = f"{where}[{j}]"
        if not isinstance(edge, dict):
            raise _shape_error(rel, ewhere, "a table", edge)
        for field in ("name", "version", "marker"):
            if field in edge and not isinstance(edge[field], str):
                raise _shape_error(rel, f"{ewhere} field {field!r}", "a string", edge[field])
        if "source" in edge and not isinstance(edge["source"], dict):
            raise _shape_error(rel, f"{ewhere} field 'source'", "a table", edge["source"])
        if "extra" in edge:
            _check_str_list(rel, f"{ewhere} field 'extra'", edge["extra"])


def _check_uv_shapes(packages: list[dict], rel: str) -> None:
    for i, pkg in enumerate(packages):
        where = f"package #{i + 1}"
        if "dependencies" in pkg:
            _check_uv_edges(rel, f"{where} field 'dependencies'", pkg["dependencies"])
        if "optional-dependencies" in pkg:
            opt = pkg["optional-dependencies"]
            if not isinstance(opt, dict):
                raise _shape_error(rel, f"{where} field 'optional-dependencies'", "a table", opt)
            for extra, edges in opt.items():
                _check_uv_edges(rel, f"{where} optional-dependencies[{extra!r}]", edges)


_POETRY_OK_SOURCES = frozenset({None, "pypi"})


def _poetry_applies(
    pkg: dict, groups: tuple[str, ...], rel: str, target: TargetPython
) -> tuple[bool, tuple[str, ...]]:
    markers = pkg.get("markers")
    if markers is None:
        return True, ()
    if isinstance(markers, str):
        return marker_applies(_parse_marker_string(markers, rel), target)
    if isinstance(markers, dict):
        notes: list[str] = []
        parsed: dict[str, bool] = {}
        for group, text in markers.items():
            ok, n = marker_applies(_parse_marker_string(str(text), rel), target)
            parsed[group] = ok
            notes.extend(n)
        if groups:
            applies = any(g not in parsed or parsed[g] for g in groups)
        else:
            applies = any(parsed.values()) if parsed else True
        return applies, tuple(notes)
    raise LockfileParseError(f"unexpected markers value in {rel}: {markers!r}")


def _parse_poetry_lock(data: dict, rel: str, target: TargetPython) -> list[InventoryEntry]:
    out: list[InventoryEntry] = []
    packages = _package_tables(data, rel)
    _check_poetry_shapes(packages, rel)
    for pkg in packages:
        name = pkg.get("name")
        if not isinstance(name, str):
            raise LockfileParseError(f"{rel}: a [[package]] has no name")
        if isinstance(pkg.get("groups"), list):
            groups = tuple(str(g) for g in pkg["groups"])
        elif isinstance(pkg.get("category"), str):
            groups = (pkg["category"],)
        else:
            groups = ()
        status, version, note = _version_status(pkg.get("version"))
        notes: list[str] = [note] if note else []
        source = pkg.get("source") or {}
        source_type = source.get("type") if isinstance(source, dict) else None
        if source_type not in _POETRY_OK_SOURCES:
            status = Status.UNSUPPORTED
            notes.append(f"source type {source_type}")
        if pkg.get("optional") is True:
            notes.append("optional = true")
        applies, marker_notes = _poetry_applies(pkg, groups, rel, target)
        notes.extend(marker_notes)
        if not applies:
            status = Status.MARKER_SKIPPED
            notes.append(f"marker false for {target.name}")
        out.append(
            InventoryEntry(
                dist=canonicalize_name(name),
                version=version,
                status=status,
                source_file=rel,
                line=None,
                groups=groups,
                notes=tuple(notes),
            )
        )
    return out


def _describe_source(source: object) -> str:
    return ", ".join(f"{k} = {v!r}" for k, v in source.items()) if isinstance(source, dict) else repr(source)


def find_uv_root(
    packages: list[dict], manifest_members: list[str] | None = None, member: str | None = None
) -> dict:
    """Pick the package whose runtime closure is scanned.

    A single `editable = "."` / `virtual = "."` package wins. Otherwise a lock with
    `[manifest] members` selects among the member packages that have an editable or
    virtual path source; several need `member`. No `[manifest] members`: the A1a error.
    """
    roots = []
    candidates = []
    for pkg in packages:
        source = pkg.get("source")
        if not isinstance(source, dict):
            continue
        for kind in ("editable", "virtual"):
            if kind in source:
                candidates.append(f"{pkg.get('name')} ({kind} = {source[kind]!r})")
                if source[kind] == ".":
                    roots.append(pkg)
    listing = "; ".join(candidates) if candidates else "none"
    wanted = canonicalize_name(member) if member is not None else None
    if len(roots) == 1:
        if wanted is not None and canonicalize_name(str(roots[0].get("name"))) != wanted:
            raise UvLockRootError(
                f"unknown member {member!r}: uv.lock has a root member {roots[0].get('name')!r} "
                "(editable/virtual = \".\"), and only that one can be selected"
            )
        return roots[0]
    if not roots and manifest_members is not None:
        in_manifest = {canonicalize_name(m) for m in manifest_members}
        chosen = [
            p
            for p in packages
            if isinstance(p.get("name"), str)
            and canonicalize_name(p["name"]) in in_manifest
            and isinstance(p.get("source"), dict)
            and any(isinstance(p["source"].get(k), str) for k in ("editable", "virtual"))
        ]
        names = [canonicalize_name(p["name"]) for p in chosen]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise UvLockRootError(f"ambiguous member {dupes[0]!r}: several packages in uv.lock carry that name")
        described = "; ".join(f"{p['name']} ({_uv_member_path(p)[1]})" for p in chosen)
        if wanted is not None:
            picked = [p for p, n in zip(chosen, names) if n == wanted]
            if not picked:
                raise UvLockRootError(f"unknown member {member!r}; workspace members: {described or 'none'}")
            return picked[0]
        if len(chosen) == 1:
            return chosen[0]
        if len(chosen) > 1:
            raise UvLockRootError(
                f"uv.lock is a workspace with {len(chosen)} members, pick one with --member <name>; "
                f"members: {described}"
            )
    if not roots:
        raise UvLockRootError(
            "uv.lock has no root member (a package with source editable = \".\" or virtual = \".\"); "
            f"editable/virtual candidates: {listing}"
        )
    raise UvLockRootError(
        f"uv.lock has {len(roots)} root members, expected exactly one; candidates: {listing}"
    )


def _uv_member_path(pkg: dict) -> tuple[str, str]:
    source = pkg["source"]
    kind = "editable" if isinstance(source.get("editable"), str) else "virtual"
    return kind, source[kind]


def _uv_manifest_members(data: dict, rel: str) -> list[str] | None:
    if "manifest" not in data:
        return None
    manifest = data["manifest"]
    if not isinstance(manifest, dict):
        raise _shape_error(rel, "'manifest'", "a table", manifest)
    if "members" not in manifest:
        return None
    _check_str_list(rel, "'manifest' field 'members'", manifest["members"])
    return manifest["members"]


_UV_REGISTRY_ONLY = "registry"


def _uv_resolve_edge(edge: dict, by_name: dict[str, list[int]], packages: list[dict]) -> int:
    name = edge.get("name")
    if not isinstance(name, str):
        raise UvLockResolutionError(f"uv.lock edge has no name: {edge!r}")
    cands = by_name.get(canonicalize_name(name), [])
    if "version" in edge:
        cands = [i for i in cands if packages[i].get("version") == edge["version"]]
    if "source" in edge:
        cands = [i for i in cands if packages[i].get("source") == edge["source"]]
    if not cands:
        raise UvLockResolutionError(f"uv.lock edge to {name!r} matches no package in the lock")
    if len(cands) > 1:
        raise UvLockResolutionError(
            f"uv.lock edge to {name!r} is ambiguous: {len(cands)} packages match "
            "and the edge carries no version or source to choose between them"
        )
    return cands[0]


def _uv_edges(pkg: dict, extra: str | None) -> list[dict]:
    if extra is None:
        edges = pkg.get("dependencies", [])
    else:
        edges = (pkg.get("optional-dependencies") or {}).get(extra, [])
    if not isinstance(edges, list) or not all(isinstance(e, dict) for e in edges):
        raise UvLockResolutionError(f"uv.lock package {pkg.get('name')!r} has malformed dependency edges")
    return edges


def _parse_uv_lock(
    data: dict, path: Path, rel: str, member: str | None, python: TargetPython
) -> tuple[list[InventoryEntry], list[str], str, str | None, dict[str, tuple[str, ...]]]:
    version = data.get("version")
    if version != 1 or isinstance(version, bool):
        raise UvLockFormatError(f"{rel}: unsupported uv.lock version {version!r}; only version 1 is read")
    packages = _package_tables(data, rel)
    _check_uv_shapes(packages, rel)
    root = find_uv_root(packages, _uv_manifest_members(data, rel), member)
    root_idx = next(i for i, p in enumerate(packages) if p is root)
    by_name: dict[str, list[int]] = {}
    for i, p in enumerate(packages):
        if isinstance(p.get("name"), str):
            by_name.setdefault(canonicalize_name(p["name"]), []).append(i)

    true_reached: set[int] = set()
    false_seen: set[int] = set()
    marker_notes: dict[int, list[str]] = {}
    graph: dict[str, set[str]] = {}
    notes: list[str] = []
    kind, rel_path = _uv_member_path(root)
    app_root, selected = ".", None
    if rel_path != ".":
        app_root = _check_dir(path.parent, rel_path, str(root.get("name")))
        selected = canonicalize_name(root["name"])
        notes.append(f"uv workspace member '{selected}' selected ({kind} = '{rel_path}')")
    expanded: set[tuple[int, str | None]] = set()
    stack: list[tuple[int, str | None]] = [(root_idx, None)]
    while stack:
        idx, extra = stack.pop()
        if (idx, extra) in expanded:
            continue
        expanded.add((idx, extra))
        for edge in _uv_edges(packages[idx], extra):
            target = _uv_resolve_edge(edge, by_name, packages)
            if target == root_idx:
                note = f"edge to root member {packages[root_idx].get('name')!r} ignored"
                if note not in notes:
                    notes.append(note)
                continue
            marker = edge.get("marker")
            applies, mnotes = (True, ())
            if marker is not None:
                applies, mnotes = marker_applies(_parse_marker_string(str(marker), rel), python)
            if mnotes:
                marker_notes.setdefault(target, []).extend(mnotes)
            if not applies:
                false_seen.add(target)
                continue
            true_reached.add(target)
            if idx != root_idx:
                graph.setdefault(canonicalize_name(packages[idx]["name"]), set()).add(
                    canonicalize_name(packages[target]["name"]))
            stack.append((target, None))
            for x in edge.get("extra", []) or []:
                stack.append((target, str(x)))

    out: list[InventoryEntry] = []
    for i, pkg in enumerate(packages):
        if i == root_idx or (i not in true_reached and i not in false_seen):
            continue
        status, ver, note = _version_status(pkg.get("version"))
        entry_notes = [note] if note else []
        source = pkg.get("source")
        if not isinstance(source, dict) or _UV_REGISTRY_ONLY not in source:
            status = Status.UNSUPPORTED
            entry_notes.append(f"source kind: {_describe_source(source)}")
        entry_notes.extend(dict.fromkeys(marker_notes.get(i, [])))
        if i not in true_reached:
            status = Status.MARKER_SKIPPED
            entry_notes.append(f"every edge marker is false for {python.name}")
        out.append(
            InventoryEntry(
                dist=canonicalize_name(pkg["name"]),
                version=ver,
                status=status,
                source_file=rel,
                line=None,
                notes=tuple(entry_notes),
            )
        )
    return out, notes, app_root, selected, {d: tuple(sorted(deps)) for d, deps in sorted(graph.items())}


_CANDIDATES = ("uv.lock", "poetry.lock", "requirements.txt")
_A1B_FORMATS = ("Pipfile.lock", "pylock.toml")


def discover_lockfile(root: Path) -> tuple[str | None, Path | None, list[SkippedItem]]:
    """Pick the lockfile by precedence; record every other candidate. Parses nothing."""
    winner: tuple[str, Path] | None = None
    skipped: list[SkippedItem] = []
    for name in _CANDIDATES:
        lexical = root / name
        if not os.path.lexists(lexical):
            continue
        resolved, kind, detail = _check_path(root, lexical)
        if resolved is None:
            skipped.append(SkippedItem(kind or "symlink", name, None, None, detail))
        elif winner is None:
            winner = (name, resolved)
        else:
            skipped.append(
                SkippedItem("ignored_lockfile", name, None, None, f"lower precedence than {winner[0]}")
            )
    for name in _A1B_FORMATS:
        if os.path.lexists(root / name):
            skipped.append(SkippedItem("ignored_lockfile", name, None, None, "format arrives in A1b"))
    if winner is None:
        return None, None, skipped
    return winner[0], winner[1], skipped


def _dig(data: object, *keys: str) -> object:
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _find_target(root: Path, lockfile: str | None, lock: dict | None) -> TargetPython:
    """The Python version from the first constraint that exists (DECISIONS §42 item 5)."""
    if lockfile == "uv.lock" and (value := _dig(lock, "requires-python")) is not None:
        return target_from_constraint(value, "uv.lock requires-python")
    if lockfile == "poetry.lock" and (value := _dig(lock, "metadata", "python-versions")) is not None:
        return target_from_constraint(value, "poetry.lock python-versions", poetry=True)
    name = "pyproject.toml"
    path, kind, _ = _check_path(root, root / name)
    if path is None:
        return DEFAULT_TARGET if kind == "include_missing" else default_target(f"{name} cannot be read")
    try:
        data = _load_toml(path, name)
    except LockfileParseError:
        return default_target(f"{name} cannot be parsed")
    if (value := _dig(data, "project", "requires-python")) is not None:
        return target_from_constraint(value, f"{name} requires-python")
    if (value := _dig(data, "tool", "poetry", "dependencies", "python")) is not None:
        return target_from_constraint(value, f"{name} poetry python", poetry=True)
    return DEFAULT_TARGET


def build_inventory(root: Path, member: str | None = None, python: str | None = None) -> Inventory:
    try:
        resolved = Path(root).resolve(strict=True)
    except OSError as exc:
        raise ScanRootError(f"scan root not found: {root}") from exc
    if not resolved.is_dir():
        raise ScanRootError(f"scan root is not a directory: {root}")
    lockfile, path, skipped = discover_lockfile(resolved)
    if member is not None and lockfile != "uv.lock":
        raise MemberOptionError(
            f"--member {member!r} only applies to a uv.lock workspace; "
            + (f"the lockfile found is {lockfile}" if lockfile else "no lockfile was found")
        )
    lock = _load_toml(path, lockfile) if path is not None and lockfile in ("uv.lock", "poetry.lock") else None
    target = explicit_target(python) if python is not None else _find_target(resolved, lockfile, lock)
    tree = _RequirementsTree(resolved, target)
    entries: list[InventoryEntry] = []
    lock_notes: list[str] = []
    app_root: str | None = "." if lockfile is not None else None
    selected: str | None = None
    graph: dict[str, tuple[str, ...]] | None = None
    if lockfile == "requirements.txt" and path is not None:
        tree.parse(path)
        entries = _apply_taint(tree.entries, tree.taints)
    elif lockfile == "poetry.lock" and lock is not None:
        entries = _parse_poetry_lock(lock, "poetry.lock", target)
    elif lockfile == "uv.lock" and lock is not None and path is not None:
        entries, lock_notes, app_root, selected, graph = _parse_uv_lock(lock, path, "uv.lock", member, target)
    hint = HINT if lockfile is None or any(e.status is Status.UNPINNED for e in entries) else None
    return Inventory(
        str(resolved),
        lockfile,
        tuple(entries),
        tuple(skipped) + tuple(tree.skipped),
        hint,
        tuple(lock_notes),
        app_root=app_root,
        member=selected,
        dependency_graph=graph,
        target=target,
    )
