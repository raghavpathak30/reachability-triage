import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath

from reachability.index.edges_models import CallEdge
from reachability.index.entrypoint_models import Entrypoint
from reachability.index.entrypoints import is_test_relpath
from reachability.index.reachability import ReachabilityBatch, _bfs, _build_by_caller
from reachability.index.reachability_models import ReachabilityResult, Verdict
from reachability.scan.combined import CombinedIndex
from reachability.scan.models import PathEdge, Target
from reachability.scan.reasons import ReasonCode, aggregate_reasons, classify_engine_reason


@dataclass
class QueryContext:
    combined: CombinedIndex
    entrypoints: list[Entrypoint]
    by_caller: dict[str, list[CallEdge]]
    paths_non_test: dict[str, list[CallEdge]]
    paths_test: dict[str, list[CallEdge]]
    queries: int = 0
    query_seconds: list[float] = field(default_factory=list)
    edges: list = field(default_factory=list)
    batch: ReachabilityBatch | None = None
    setup_seconds: float = 0.0


def make_context(combined: CombinedIndex) -> QueryContext:
    app_modules = combined.app_modules
    entrypoints = [
        replace(ep, is_test=True)
        if not ep.is_test and is_test_relpath(PurePosixPath(combined.display_path(ep.file).removeprefix("app/")))
        else ep
        for ep in combined.index.entrypoints
        if ep.module in app_modules
    ]
    all_edges = combined.index.edges + combined.link_edges
    by_caller = _build_by_caller(all_edges)
    non_test = list(dict.fromkeys(ep.node_id for ep in entrypoints if not ep.is_test))
    test = list(dict.fromkeys(ep.node_id for ep in entrypoints if ep.is_test))
    return QueryContext(
        combined,
        entrypoints,
        by_caller,
        _bfs(non_test, by_caller, allow_low=False),
        _bfs(test, by_caller, allow_low=False),
        edges=all_edges,
    )


def get_batch(ctx: QueryContext) -> ReachabilityBatch:
    """The per-scan prepared engine batch (index edges + link edges), built once."""
    if ctx.batch is None:
        start = time.monotonic()
        batch = ReachabilityBatch(ctx.entrypoints, ctx.edges or ctx.combined.index.edges, ctx.combined.index.report)
        batch.prepare()
        ctx.setup_seconds = time.monotonic() - start
        ctx.batch = batch
    return ctx.batch


def to_path(ctx: QueryContext, edges: list[CallEdge]) -> list[PathEdge]:
    return [
        PathEdge(ctx.combined.display_path(e.file), e.lineno, e.caller_id, e.callee_id) for e in edges
    ]


@dataclass(frozen=True)
class ExactHit:
    verdict: str  # reachable | reachable_only_from_tests
    target: Target
    path: list[PathEdge]


def _lookup(ctx: QueryContext, targets: list[Target], confidence: str) -> ExactHit | None:
    best: tuple[tuple[int, int, str], ExactHit] | None = None
    for t in targets:
        if t.confidence != confidence:
            continue
        if t.node_id in ctx.paths_non_test:
            verdict, edges = "reachable", ctx.paths_non_test[t.node_id]
        elif t.node_id in ctx.paths_test:
            verdict, edges = "reachable_only_from_tests", ctx.paths_test[t.node_id]
        else:
            continue
        if not edges:
            continue
        rank = (0 if verdict == "reachable" else 1, len(edges), t.node_id)
        if best is None or rank < best[0]:
            best = (rank, ExactHit(verdict, t, to_path(ctx, edges)))
    return best[1] if best else None


def exact_lookup(ctx: QueryContext, targets: list[Target]) -> ExactHit | None:
    """A high target's exact node id must be reached by the confident-edge BFS."""
    return _lookup(ctx, targets, "high")


def unconfirmed_lookup(ctx: QueryContext, targets: list[Target]) -> ExactHit | None:
    """Same lookup over medium targets: a path exists but the target is not named and changed."""
    return _lookup(ctx, targets, "medium")


def format_path(path: list[PathEdge]) -> str:
    return "; ".join(f"{e.file}:{e.lineno} {e.caller} -> {e.callee}" for e in path)


def _clean(ctx: QueryContext, text: str) -> str:
    root = re.escape(str(ctx.combined.root))
    return re.sub(root + r"/([^\s:]+)", lambda m: ctx.combined.display.get(m.group(1), m.group(1)), text)


def classify_result(result: ReachabilityResult) -> tuple[ReasonCode, str | None, bool]:
    """Map one engine result to (code, detail, path_is_partial). Never a confident negative."""
    if result.verdict in (Verdict.REACHABLE, Verdict.REACHABLE_ONLY_FROM_TESTS):
        matched = result.path[-1].callee_id if result.path else "?"
        return ReasonCode.NO_PATH_FOUND, f"engine name match hit a different node: {matched}", False
    if result.verdict is Verdict.NOT_REACHABLE:
        return ReasonCode.NO_PATH_FOUND, None, False
    code = classify_engine_reason(result.reason)
    if code is None:
        return ReasonCode.NO_PATH_FOUND, f"unmapped engine reason: {result.reason}", result.path is not None
    return code, None, result.path is not None


@dataclass(frozen=True)
class ReasonResult:
    code: ReasonCode
    detail: str | None
    partial_path: list[PathEdge] | None


def derive_reason(
    ctx: QueryContext,
    targets: list[Target],
    can_continue: Callable[[], bool] = lambda: True,
    clock: Callable[[], float] | None = None,
) -> ReasonResult | None:
    """Engine reason for an advisory with no exact hit; None if the budget stopped it."""
    if not ctx.entrypoints:
        return ReasonResult(ReasonCode.NO_APP_ENTRYPOINTS, None, None)
    codes: list[ReasonCode] = []
    details: dict[ReasonCode, str] = {}
    partials: dict[ReasonCode, list[PathEdge]] = {}
    for t in targets:
        if not can_continue():
            return None
        batch = get_batch(ctx)
        if not can_continue():
            return None
        start = clock() if clock else 0.0
        result = batch.query(t.module, t.qualname.split(".")[-1])
        ctx.queries += 1
        if clock:
            ctx.query_seconds.append(clock() - start)
        code, detail, partial = classify_result(result)
        codes.append(code)
        if detail and code not in details:
            details[code] = _clean(ctx, detail)
        if partial and result.path and code not in partials:
            partials[code] = to_path(ctx, result.path)
    code = aggregate_reasons(codes)
    return ReasonResult(code, details.get(code), partials.get(code))
