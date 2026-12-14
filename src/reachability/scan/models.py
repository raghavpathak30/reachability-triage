from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Gap:
    # closure kinds (CLOSURE_GAP_KINDS): no_wheel, budget, not_fetched_offline, unparsed_file, skipped_symlink,
    # unreadable_path, excluded_dir, collision, shadowed_module, dist_error, index_error, unresolved_relative_import
    # other kinds: link_error, fix_commit_unavailable, metadata_skipped
    kind: str
    dist: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "dist": self.dist, "detail": self.detail}


CLOSURE_GAP_KINDS = frozenset(
    {
        "no_wheel", "budget", "unparsed_file", "skipped_symlink", "unreadable_path",
        "excluded_dir", "collision", "shadowed_module", "dist_error", "index_error", "unresolved_relative_import",
        "not_fetched_offline",
    }
)


def closure_gaps(gaps: "list[Gap]") -> int:
    """The number of gaps that can hide an import (DECISIONS §32 item 1)."""
    return sum(1 for g in gaps if g.kind in CLOSURE_GAP_KINDS)


@dataclass(frozen=True)
class Target:
    node_id: str
    module: str
    qualname: str
    ordinal: int
    file: str
    lineno: int
    changed: str  # changed | added | removed
    confidence: str = "medium"
    named: bool = False
    in_fix_commit: bool = False
    fix_commits: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.module, self.qualname, self.ordinal)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "file": self.file,
            "lineno": self.lineno,
            "confidence": self.confidence,
            "named": self.named,
            "changed": self.changed,
            "fix_commits": list(self.fix_commits),
            "in_fix_commit": self.in_fix_commit,
        }


@dataclass(frozen=True)
class PathEdge:
    file: str
    lineno: int
    caller: str
    callee: str

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "lineno": self.lineno, "caller": self.caller, "callee": self.callee}


@dataclass(frozen=True)
class Finding:
    advisory_id: str
    aliases: list[str]
    dist: str
    version: str
    fixed_in: str | None
    verdict: str  # reachable | reachable_only_from_tests | unknown
    evidence_level: str | None
    reason_code: str | None
    path: list[PathEdge] | None = None
    partial_path: list[PathEdge] | None = None
    targets: list[Target] = field(default_factory=list)
    targets_truncated: bool = False
    detail: str | None = None
    evidence: dict[str, Any] | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "aliases": list(self.aliases),
            "dist": self.dist,
            "version": self.version,
            "fixed_in": self.fixed_in,
            "verdict": self.verdict,
            "evidence_level": self.evidence_level,
            "reason_code": self.reason_code,
            "path": None if self.path is None else [e.to_dict() for e in self.path],
            "partial_path": None if self.partial_path is None else [e.to_dict() for e in self.partial_path],
            "targets": [t.to_dict() for t in self.targets],
            "targets_truncated": self.targets_truncated,
            "detail": self.detail,
            "evidence": self.evidence,
            "message": self.message,
        }


@dataclass(frozen=True)
class FetchedDist:
    dist: str
    version: str
    status: str  # fetched | no_wheel | budget
    wheel_filename: str | None = None
    sha256: str | None = None
    root: Path | None = None
    reason: str | None = None
    error: str | None = None  # exception class name when the fetch itself raised


@dataclass
class FetchResult:
    dists: dict[tuple[str, str], FetchedDist] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)


@dataclass
class ScanResult:
    snapshot_date: str
    snapshot_sha256: str
    target_env: str
    app_root: str | None
    lead: str | None
    lockfile: str | None
    hint: str | None
    packages: list[dict[str, Any]]
    malicious: list[dict[str, Any]]
    findings: list[Finding]
    gaps: list[Gap]
    closure_complete: bool
    closure_gaps: int
    stats: dict[str, Any]
    timings: dict[str, float]
    notes: list[str] = field(default_factory=list)
