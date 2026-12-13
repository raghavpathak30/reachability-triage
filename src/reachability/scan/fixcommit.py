"""Fix-commit lookup: which functions did an advisory's own fix commit change.

Commit URLs come only from the snapshot record's references. Diff text and wheel source are
parsed as text and with `ast`; nothing is imported or run.
"""

import os
import re
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from reachability.index.symbol_models import NodeKind
from reachability.scan.advisories import Record
from reachability.scan.combined import wheel_top_level_files
from reachability.scan.models import Gap
from reachability.scan.targets import Key, SymbolSet
from reachability.scan.textsafe import strip_control_line

OWNER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
REPO_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")
SHA_RE = re.compile(r"[0-9a-fA-F]{7,40}")
_COMMIT_URL = re.compile(
    r"https://github\.com/([^/\s?#]+)/([^/\s?#]+)/commit/([0-9a-f]{7,40})/?", re.IGNORECASE
)
_PACKAGE_URL = re.compile(r"https://github\.com/([^/\s?#]+)/([^/\s?#]+?)(?:\.git)?/?", re.IGNORECASE)


@dataclass(frozen=True)
class Commit:
    owner: str
    repo: str
    sha: str

    def label(self) -> str:
        return f"{self.owner}/{self.repo}@{self.sha}"


def valid_parts(owner: str, repo: str, sha: str) -> bool:
    return bool(
        OWNER_RE.fullmatch(owner)
        and REPO_RE.fullmatch(repo)
        and not repo.startswith(".")
        and SHA_RE.fullmatch(sha)
    )


def package_repo(record: Record) -> tuple[str, str] | None:
    for rtype, url in record.references:
        if rtype == "PACKAGE":
            m = _PACKAGE_URL.fullmatch(url)
            if m:
                return m.group(1).lower(), m.group(2).lower()
    return None


def usable_commits(records: list[Record]) -> list[Commit]:
    """Same-repo GitHub commit URLs (any reference type), union over the records, in sorted order."""
    found: dict[tuple[str, str, str], Commit] = {}
    for rec in records:
        repo = package_repo(rec)
        if repo is None:
            continue
        for _rtype, url in rec.references:
            m = _COMMIT_URL.fullmatch(url)
            if not m:
                continue
            owner, name, sha = m.group(1), m.group(2), m.group(3).lower()
            if (owner.lower(), name.lower()) != repo or not valid_parts(owner, name, sha):
                continue
            found.setdefault((owner.lower(), name.lower(), sha), Commit(owner.lower(), name.lower(), sha))
    return [found[k] for k in sorted(found)]


# ---- diff sources -------------------------------------------------------------------------

MAX_DIFF_BYTES = 2 * 1024 * 1024
DIFF_SECONDS = 30.0
MAX_DIFFS = 250
DIFFS_TOTAL_SECONDS = 300.0
GAP_KIND = "fix_commit_unavailable"


class DiffUnavailable(Exception):
    """A diff that cannot be had; the message is a short status class, never a response body."""


class DiffFetcher(Protocol):
    def fetch_diff(self, owner: str, repo: str, sha: str) -> str: ...


def looks_like_diff(text: str) -> bool:
    return "diff --git" in text or text.startswith("--- ") or "\n--- " in text


def safe_path(root: Path, owner: str, repo: str, sha: str) -> Path:
    """`root/owner/repo/sha.diff` from validated parts; never through a symlink, never outside root."""
    if not valid_parts(owner, repo, sha):
        raise DiffUnavailable("invalid owner/repo/sha")
    path = root / owner.lower() / repo.lower() / f"{sha.lower()}.diff"
    cur = root
    for part in path.relative_to(root).parts:
        cur = cur / part
        if cur.is_symlink():
            raise DiffUnavailable("unsafe path (symlink)")
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        raise DiffUnavailable("unsafe path") from None
    return path


def _read_text(path: Path) -> str:
    with path.open("rb") as f:
        data = f.read(MAX_DIFF_BYTES + 1)
    if len(data) > MAX_DIFF_BYTES:
        raise DiffUnavailable("size cap")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise DiffUnavailable("decode error") from None


class LocalDiffDir:
    """Offline diffs: `<root>/<owner>/<repo>/<sha>.diff`, read only for a commit named by the record."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def fetch_diff(self, owner: str, repo: str, sha: str) -> str:
        path = safe_path(self.root, owner, repo, sha)
        if not path.is_file():
            raise DiffUnavailable("no local diff")
        return _read_text(path)


def short_reason(exc: BaseException) -> str:
    if isinstance(exc, DiffUnavailable):
        return str(exc)
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, UnicodeDecodeError):
        return "decode error"
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        return f"HTTP {code}"
    if isinstance(exc, OSError):
        return "network error"
    return f"error: {type(exc).__name__}"


def gap_for(dist: str | None, commit: Commit, reason: str) -> Gap:
    detail = strip_control_line(f"{commit.label()}: {reason}")[:200]
    return Gap(GAP_KIND, dist, detail)


class DiffStore:
    """Cache plus fetch for fix-commit diffs. Every failure is recorded as a reason, never raised."""

    def __init__(
        self,
        cache_root: Path,
        fetcher: DiffFetcher | None,
        *,
        max_diffs: int | None = None,
        max_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        no_source_reason: str = "no diff source",
    ):
        self.root = Path(cache_root) / "fix-commits"
        self.no_source_reason = no_source_reason
        self.fetcher = fetcher
        self.max_diffs = MAX_DIFFS if max_diffs is None else max_diffs
        self.max_seconds = DIFFS_TOTAL_SECONDS if max_seconds is None else max_seconds
        self.clock = clock
        self.results: dict[Commit, tuple[str | None, str | None]] = {}
        self.fetched = 0  # diffs obtained: cache hits plus successful source reads with a valid diff
        self.cached = 0  # the cache-hit part of `fetched`
        self.attempted = 0  # source (network or local-dir) tries; the per-scan diff budget counts these
        self.unavailable: dict[str, int] = {}
        self.spent = 0.0

    def _fail(self, commit: Commit, reason: str) -> tuple[None, str]:
        self.unavailable[reason] = self.unavailable.get(reason, 0) + 1
        self.results[commit] = (None, reason)
        return None, reason

    def get(self, commit: Commit) -> tuple[str | None, str | None]:
        if commit in self.results:
            return self.results[commit]
        try:
            return self._get(commit)
        except Exception as exc:
            return self._fail(commit, short_reason(exc))

    def _get(self, commit: Commit) -> tuple[str | None, str | None]:
        cache = safe_path(self.root, commit.owner, commit.repo, commit.sha)
        use_cache = not isinstance(self.fetcher, LocalDiffDir)  # the cache holds network-fetched diffs only
        if use_cache and cache.is_file():
            try:
                text = _read_text(cache)
                if looks_like_diff(text):
                    self.cached += 1
                    self.fetched += 1
                    self.results[commit] = (text, None)
                    return text, None
            except DiffUnavailable:
                pass
            cache.unlink(missing_ok=True)  # corrupt: refetch once
        if self.fetcher is None:
            return self._fail(commit, self.no_source_reason)
        if self.attempted >= self.max_diffs:
            return self._fail(commit, f"diff budget: {self.max_diffs}")
        if self.spent >= self.max_seconds:
            return self._fail(commit, f"diff budget: {self.max_seconds:.0f} s")
        start = self.clock()
        self.attempted += 1
        try:
            text = self.fetcher.fetch_diff(commit.owner, commit.repo, commit.sha)
        finally:
            self.spent += self.clock() - start
        if len(text.encode("utf-8", "replace")) > MAX_DIFF_BYTES:
            return self._fail(commit, "size cap")
        if not looks_like_diff(text):
            return self._fail(commit, "not a diff")
        if use_cache:
            self._write(cache, text)
        self.fetched += 1
        self.results[commit] = (text, None)
        return text, None

    def _write(self, cache: Path, text: str) -> None:
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=cache.parent, prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(text.encode("utf-8"))
                os.replace(tmp, cache)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        except OSError:
            pass  # a cache that cannot be written only costs a refetch


# ---- unified-diff parser ------------------------------------------------------------------

MAX_HUNKS_PER_DIFF = 2000
MAX_HUNKS_PER_SCAN = 20000
_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SKIP_SEGMENTS = frozenset({"tests", "test", "docs"})
_LINES = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> list[str]:
    """Split on the line boundaries `ast` counts (never str.splitlines)."""
    return _LINES.split(text)


@dataclass(frozen=True)
class Hunk:
    items: tuple[tuple[str, str], ...]  # (" " | "-" | "+", text without trailing whitespace)

    @property
    def removed_side(self) -> list[str]:
        return [t for op, t in self.items if op in " -"]

    @property
    def added_side(self) -> list[str]:
        return [t for op, t in self.items if op in " +"]


@dataclass(frozen=True)
class FileDiff:
    path: str
    hunks: tuple[Hunk, ...]


def _clean_path(raw: str) -> str | None:
    raw = raw.split("\t")[0].strip()
    if raw == "/dev/null" or raw.startswith('"'):
        return None
    return raw[2:] if raw[:2] in ("a/", "b/") else raw


def _wanted(path: str) -> bool:
    parts = path.split("/")
    return path.endswith(".py") and not any(p in _SKIP_SEGMENTS for p in parts[:-1])


def parse_diff(text: str, counters: dict[str, int] | None = None) -> list[FileDiff]:
    """Parse a unified diff into per-file hunks, keeping only .py files outside tests/test/docs.

    A hunk whose body disagrees with its header counts, or that is cut short, is dropped.
    """
    counters = counters if counters is not None else {}

    def bump(name: str) -> None:
        counters[name] = counters.get(name, 0) + 1

    lines = text.split("\n")
    out: list[FileDiff] = []
    i, n = 0, len(lines)
    while i < n:
        if not lines[i].startswith("diff --git "):
            i += 1
            continue
        i += 1
        old = new = None
        saw_old = saw_new = False
        hunks: list[Hunk] = []
        in_hunks = False
        while i < n and not lines[i].startswith("diff --git "):
            line = lines[i]
            if not in_hunks and line.startswith("--- "):
                old, saw_old = _clean_path(line[4:]), True
            elif not in_hunks and line.startswith("+++ "):
                new, saw_new = _clean_path(line[4:]), True
            elif line.startswith("@@"):
                in_hunks = True
                m = _HUNK.match(line)
                i += 1
                if not m:
                    bump("bad_header")
                    continue
                old_rem = int(m.group(2)) if m.group(2) is not None else 1
                new_rem = int(m.group(4)) if m.group(4) is not None else 1
                items: list[tuple[str, str]] = []
                ok = True
                while old_rem > 0 or new_rem > 0:
                    if i >= n or (i == n - 1 and not lines[i]):
                        ok = False
                        bump("truncated")
                        break
                    body = lines[i]
                    if body.startswith("\\"):
                        i += 1
                        continue
                    op, rest = (body[:1] or " "), body[1:]
                    if op == " " and old_rem > 0 and new_rem > 0:
                        old_rem -= 1
                        new_rem -= 1
                    elif op == "-" and old_rem > 0:
                        old_rem -= 1
                    elif op == "+" and new_rem > 0:
                        new_rem -= 1
                    else:
                        ok = False
                        bump("bad_header")
                        break
                    items.append((op, rest.rstrip()))
                    i += 1
                if not ok:
                    while i < n and not lines[i].startswith(("@@", "diff --git ")):
                        i += 1
                while i < n and lines[i].startswith("\\"):
                    i += 1
                if ok:
                    hunks.append(Hunk(tuple(items)))
                continue
            i += 1
        if not (saw_old and saw_new) or old is None or new is None or old != new or not _wanted(new):
            if saw_old and saw_new and old is not None and new is not None and old != new:
                bump("rename_skipped")
            continue
        if len(hunks) > MAX_HUNKS_PER_DIFF:
            counters["too_many_hunks"] = counters.get("too_many_hunks", 0) + len(hunks) - MAX_HUNKS_PER_DIFF
            hunks = hunks[:MAX_HUNKS_PER_DIFF]
        out.append(FileDiff(new, tuple(hunks)))
    return out


# ---- attribution --------------------------------------------------------------------------

FIX_KINDS = frozenset({NodeKind.FUNCTION, NodeKind.ASYNCFUNCTION, NodeKind.METHOD})


def _bump(counters: dict[str, int], name: str, n: int = 1) -> None:
    counters[name] = counters.get(name, 0) + n


def _module_of(rel: str) -> str:
    parts = rel[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


_DENIED_PREFIX = frozenset({
    "examples", "example", "docs", "doc", "tests", "test", "testing", "benchmarks", "bench",
    "scripts", "tools", "vendor", "_vendor", "third_party",
})


def map_path(diff_path: str, rels: list[str], counters: dict[str, int]) -> str | None:
    """The wheel file a diff path names: the diff path equals the wheel path or ends with it on a `/` boundary."""
    d = diff_path.split("/")
    matches = [rel for rel in rels if diff_path == rel or diff_path.endswith("/" + rel)]
    if not matches:
        shared = [(n, rel) for rel in rels if (n := _common_suffix(d, rel.split("/"))) > 0]
        top = max((n for n, _ in shared), default=0)
        _bump(counters, "files_suffix_tie" if sum(1 for n, _ in shared if n == top) > 1 else "files_unmapped")
        return None
    best_len = max(len(r.split("/")) for r in matches)
    best = [r for r in matches if len(r.split("/")) == best_len]
    if len(best) > 1:
        _bump(counters, "files_suffix_tie")
        return None
    rel = best[0]
    if best_len == 1 and d not in ([rel], ["src", rel]):
        _bump(counters, "files_one_segment")
        return None
    if _DENIED_PREFIX & set(d[: len(d) - best_len]):
        _bump(counters, "files_denied_prefix")
        return None
    return rel


def _common_suffix(a: list[str], b: list[str]) -> int:
    n = 0
    while n < min(len(a), len(b)) and a[-1 - n] == b[-1 - n]:
        n += 1
    return n


def _prepare(text: str) -> list[str]:
    return [line.rstrip() for line in split_lines(text)]


def _index(lines: list[str]) -> dict[str, list[int]]:
    idx: dict[str, list[int]] = {}
    for n, line in enumerate(lines):
        idx.setdefault(line, []).append(n)
    return idx


def locate(lines: list[str], idx: dict[str, list[int]], side: list[str]) -> int | None:
    """Start of `side` as consecutive lines, only if it occurs exactly once."""
    if not side:
        return None
    found: int | None = None
    for start in idx.get(side[0], ()):
        if lines[start : start + len(side)] == side:
            if found is not None:
                return None
            found = start
    return found


def _innermost(defs: list, lineno: int):
    cover = [d for d in defs if d.start_lineno <= lineno <= d.end_lineno]
    return max(cover, key=lambda d: (d.start_lineno, -d.end_lineno), default=None)


def _common(defs: list, a: int, b: int):
    cover = [d for d in defs if d.start_lineno <= a <= d.end_lineno and d.start_lineno <= b <= d.end_lineno]
    return max(cover, key=lambda d: (d.start_lineno, -d.end_lineno), default=None)


def _attribute(hunk: Hunk, start: int, defs: list) -> set[Key]:
    """Changed lines of one located hunk, in installed coordinates, to function/method keys."""
    out: set[Key] = set()
    removed_pos = [start + k for k in range(len(hunk.removed_side))]
    items = hunk.items
    pos = 0  # index into removed side consumed so far
    for n, (op, _text) in enumerate(items):
        if op == " ":
            pos += 1
        elif op == "-":
            d = _innermost(defs, start + pos + 1)
            if d is not None and d.kind in FIX_KINDS:
                out.add(d.key)
            pos += 1
        else:
            lo = n
            while lo > 0 and items[lo - 1][0] != " ":
                lo -= 1
            hi = n
            while hi + 1 < len(items) and items[hi + 1][0] != " ":
                hi += 1
            if any(o == "-" for o, _ in items[lo : hi + 1]):
                continue  # a replacement: its `-` lines already name the function
            if pos == 0 or pos >= len(removed_pos):
                continue
            d = _common(defs, removed_pos[pos - 1] + 1, removed_pos[pos] + 1)
            if d is not None and d.kind in FIX_KINDS:
                out.add(d.key)
    return out


def fix_changed(
    diffs: list[FileDiff],
    installed_tree: Path,
    fixed_tree: Path,
    installed: SymbolSet,
    counters: dict[str, int],
) -> set[Key]:
    """Installed functions and methods changed by hunks that apply to both the installed and fixed wheel."""
    inst_files = dict(wheel_top_level_files(installed_tree))
    fixed_files = dict(wheel_top_level_files(fixed_tree))
    by_module: dict[str, list] = {}
    for sym in installed.defs.values():
        by_module.setdefault(sym.key[0], []).append(sym)
    out: set[Key] = set()
    rels = sorted(inst_files)
    for fd in diffs:
        rel = map_path(fd.path, rels, counters)
        if rel is None:
            continue
        try:
            ilines = _prepare(inst_files[rel].read_bytes().decode("utf-8", "replace"))
            flines = _prepare(fixed_files[rel].read_bytes().decode("utf-8", "replace")) if rel in fixed_files else None
        except OSError:
            _bump(counters, "files_unreadable")
            continue
        iidx = _index(ilines)
        fidx = _index(flines) if flines is not None else {}
        defs = [
            d for d in by_module.get(_module_of(rel), [])
            if d.file.as_posix() == rel or d.file.as_posix().endswith("/" + rel)
        ]
        for hunk in fd.hunks:
            if counters.get("hunks_seen", 0) >= MAX_HUNKS_PER_SCAN:
                _bump(counters, "hunks_dropped")
                _bump(counters, "hunks_over_budget")
                continue
            _bump(counters, "hunks_seen")
            at = locate(ilines, iidx, hunk.removed_side)
            applies = flines is not None and locate(flines, fidx, hunk.added_side) is not None
            if at is None or not applies:
                _bump(counters, "hunks_dropped")
                continue
            keys = _attribute(hunk, at, defs)
            _bump(counters, "hunks_attributed" if keys else "hunks_dropped")
            out |= keys
    return out


# ---- network fetcher ----------------------------------------------------------------------

GITHUB_HOST = "github.com"
_DIFF_PATH = re.compile(r"/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})\.diff")


def diff_url(owner: str, repo: str, sha: str) -> str:
    if not valid_parts(owner, repo, sha):
        raise DiffUnavailable("invalid owner/repo/sha")
    return f"https://{GITHUB_HOST}/{owner}/{repo}/commit/{sha.lower()}.diff"


def check_diff_url(url: str) -> None:
    """Only `https://github.com/{owner}/{repo}/commit/{sha}.diff`; nothing else on any host."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise DiffUnavailable("only https is allowed")
    if (
        parts.hostname != GITHUB_HOST
        or parts.username
        or parts.password
        or parts.port not in (None, 443)
        or parts.query
        or parts.fragment
    ):
        raise DiffUnavailable("off-host url")
    m = _DIFF_PATH.fullmatch(parts.path)
    if not m or not valid_parts(m.group(1), m.group(2), m.group(3)):
        raise DiffUnavailable("not a commit diff url")


class _CheckedGitHubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            check_diff_url(newurl)
        except DiffUnavailable:
            raise DiffUnavailable("off-host redirect") from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHubDiffFetcher:
    """HTTPS GET of a commit's `.diff` on github.com. No API, no token."""

    def __init__(self, opener=None, clock: Callable[[], float] = time.monotonic):
        self.opener = opener if opener is not None else build_opener(_CheckedGitHubRedirect)
        self.clock = clock

    def fetch_diff(self, owner: str, repo: str, sha: str) -> str:
        url = diff_url(owner, repo, sha)
        check_diff_url(url)
        resp = self.opener.open(Request(url, headers={"User-Agent": "reachability-scan"}), timeout=DIFF_SECONDS)
        try:
            final = getattr(resp, "geturl", None)
            if final is not None:
                try:
                    check_diff_url(final())
                except DiffUnavailable:
                    raise DiffUnavailable("off-host redirect") from None
            start = self.clock()
            chunks: list[bytes] = []
            total = 0
            while True:
                if self.clock() - start > DIFF_SECONDS:
                    raise DiffUnavailable("timeout")
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DIFF_BYTES:
                    raise DiffUnavailable("size cap")
                chunks.append(chunk)
        finally:
            resp.close()
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError:
            raise DiffUnavailable("decode error") from None
