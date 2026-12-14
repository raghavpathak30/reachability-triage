import dataclasses
import statistics
import string
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from packaging.utils import canonicalize_name

from reachability.scan.advisories import NO_FIX, MatchResult, Snapshot, build_report, load_snapshot
from reachability.scan.closure import Closure, compute_closure, module_name_collisions
from reachability.scan.combined import CombinedIndex, build_combined, check_app_input
from reachability.scan.distmeta import DistMeta, depended_on_by, dist_entry_points, read_dist_meta, requires_changed
from reachability.scan.fixcommit import (
    Commit,
    DiffFetcher,
    DiffStore,
    FileDiff,
    LocalDiffDir,
    fix_changed,
    gap_for,
    parse_diff,
    usable_commits,
)
from reachability.scan.fetch import (
    OFFLINE_REASON,
    Fetcher,
    FetchBudget,
    LocalDirFetcher,
    fetch_dist,
    fetch_dists,
)
from reachability.scan.inventory import Status, build_inventory
from reachability.scan.lock_wheels import read_lock_wheels
from reachability.scan.models import FetchedDist, Finding, Gap, ScanResult, Target, closure_gaps
from reachability.scan.query import QueryContext, derive_reason, exact_lookup, format_path, make_context, unconfirmed_lookup
from reachability.scan.reasons import (
    ALLOWED_LEVELS,
    INDEX_FAILED_PREFIX,
    OFFLINE_MISS_MESSAGE,
    EvidenceLevel,
    TEMPLATES,
    ReasonCode,
    render_index_failed,
    render_message,
    render_proven_message,
)
from reachability.scan.targets import (
    diff_symbols,
    named_names,
    non_py_changed,
    resolve_targets,
    symbols_from_tables,
    symbols_from_tree,
)
from reachability.scan.unseen import possible_unseen_importers, unseen_dists


class FixContext:
    """Prefetched fix-commit diffs and their counters; analysis only reads from it."""

    def __init__(self, store: DiffStore):
        self.store = store
        self.counters: dict[str, int] = {}
        self.parsed: dict[Commit, list[FileDiff]] = {}
        self.advisories_with_commit = 0
        self.advisories_attributed = 0

    def diffs(self, commits: list[Commit]) -> list[FileDiff]:
        out: list[FileDiff] = []
        for c in commits:
            if c not in self.parsed:
                text, _reason = self.store.results.get(c, (None, None))
                self.parsed[c] = parse_diff(text, self.counters) if text is not None else []
            out.extend(self.parsed[c])
        return out


def _commits_of(snapshot: Snapshot, m: MatchResult) -> list[Commit]:
    return usable_commits([r for r in (snapshot.records.get(i) for i in m.ids) if r is not None])


def _prefetch_diffs(report, snapshot, fetched, fix_fetched, fix: FixContext, gaps: list[Gap]) -> None:
    seen: set[tuple[str | None, Commit]] = set()
    for m in sorted(report.findings, key=lambda m: (m.dist, m.version, m.fixed_in, m.ids)):
        dist = canonicalize_name(m.dist)
        try:
            commits = _commits_of(snapshot, m)
            if commits:
                fix.advisories_with_commit += 1
            fd, ffd = fetched.dists.get((dist, m.version)), fix_fetched.get((dist, m.fixed_in))
            if m.fixed_in == NO_FIX or fd is None or fd.status != "fetched" or ffd is None or ffd.status != "fetched":
                continue
            for c in commits:
                _text, reason = fix.store.get(c)
                if reason is not None and (dist, c) not in seen:
                    seen.add((dist, c))
                    gaps.append(gap_for(dist, c, reason))
        except Exception as exc:
            gaps.append(Gap("fix_commit_unavailable", dist, f"{m.ids[0]}: error: {type(exc).__name__}"))


ANALYSIS_SECONDS = 600.0
MAX_ADVISORIES = 200


def _advisory_identity(snapshot: Snapshot, ids: tuple[str, ...]) -> tuple[str, list[str]]:
    chosen = next((i for i in ids if i.startswith("GHSA-")), ids[0])
    others = set(ids)
    for i in ids:
        rec = snapshot.records.get(i)
        if rec:
            others.update(rec.aliases)
    others.discard(chosen)
    return chosen, sorted(others)


def _unknown(identity, m: MatchResult, code: ReasonCode, *, targets=None, detail=None, truncated=False,
             partial=None) -> Finding:
    advisory_id, aliases = identity
    return Finding(
        advisory_id, aliases, m.dist, m.version, None if m.fixed_in == NO_FIX else m.fixed_in,
        "unknown", None, code.value, None, partial, targets or [], truncated, detail,
    )


def _proven(identity, m: MatchResult, hit, targets, truncated=False) -> Finding:
    advisory_id, aliases = identity
    t = hit.target
    kind = "high" if t.confidence == "high" else ("named" if t.named else "changed")
    return Finding(
        advisory_id, aliases, m.dist, m.version, m.fixed_in, hit.verdict,
        EvidenceLevel.PATH_PROVEN.value, None, hit.path, None, targets, truncated, None,
        {"start_point": hit.path[0].caller, "target": t.to_dict()},
        render_proven_message(kind, target=t.node_id, path=format_path(hit.path)),
    )


def run_scan(
    root: Path,
    snapshot_path: Path,
    snapshot_sha256: str,
    fetcher: Fetcher,
    *,
    member: str | None = None,
    cache_dir: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    analysis_seconds: float = ANALYSIS_SECONDS,
    max_advisories: int = MAX_ADVISORIES,
    diff_fetcher: DiffFetcher | None = None,
    max_deps: int | None = None,
    offline: bool = False,
    python: str | None = None,
    progress: Callable[[str], None] | None = None,
    on_lead: Callable[[str], None] | None = None,
) -> ScanResult:
    t0 = clock()

    def note(text: str) -> None:
        if progress is not None:
            progress(text)

    snapshot = load_snapshot(Path(snapshot_path), snapshot_sha256)
    note(f"snapshot loaded: {snapshot.records_loaded} records, as of {snapshot.date.isoformat()}")
    inventory = build_inventory(Path(root), member=member, python=python)
    target = inventory.target
    report = build_report(inventory, snapshot)
    if on_lead is not None and report.lead:
        on_lead(report.lead)  # known before any fetch or index step, so a later failure cannot hide it
    note("inventory built")
    note(f"target Python {target.version} ({target.source})")
    app_dir = Path(root) / (inventory.app_root or ".")
    input_stats = check_app_input(app_dir)  # before any fetch (DECISIONS §32 item 6)
    gaps: list[Gap] = []
    scratch = tempfile.TemporaryDirectory(prefix="rscan-work-")
    try:
        store = Path(cache_dir) if cache_dir else Path(scratch.name) / "cache"
        # fetch phase
        t_fetch = clock()
        matched = {canonicalize_name(m.dist) for m in report.findings}
        pinned = sorted(
            {
                (canonicalize_name(e.dist), e.version)
                for e in inventory.entries
                if e.status is Status.PINNED and e.dist and e.version
            },
            key=lambda dv: (dv[0] not in matched, dv[0], dv[1]),
        )
        budget = FetchBudget(clock=clock)
        if max_deps is not None:
            budget.max_dists = max_deps
        locks = (
            read_lock_wheels(Path(inventory.root) / inventory.lockfile) if inventory.lockfile == "uv.lock" else {}
        )
        req_hashes = {
            (canonicalize_name(e.dist), e.version): e.hashes
            for e in inventory.entries
            if e.status is Status.PINNED and e.dist and e.version and e.hashes
        }
        matched_pairs = [dv for dv in pinned if dv[0] in matched]
        rest_pairs = [dv for dv in pinned if dv[0] not in matched]
        from_cache = offline and not isinstance(fetcher, LocalDirFetcher)
        note(f"fetching {len(matched_pairs)} installed wheels")
        fetched = fetch_dists(
            matched_pairs, fetcher, store, locks=locks, req_hashes=req_hashes, budget=budget, offline=from_cache,
            python=target.minor,
        )
        installed_gaps = list(fetched.gaps)  # gaps about installed wheels only, not first-fixed ones
        fix_fetched: dict[tuple[str, str], FetchedDist] = {}
        note("fetching first-fixed wheels")
        for m in sorted(report.findings, key=lambda m: (m.dist, m.version, m.fixed_in)):
            dist = canonicalize_name(m.dist)
            fd = fetched.dists.get((dist, m.version))
            if m.fixed_in == NO_FIX or fd is None or fd.status != "fetched" or (dist, m.fixed_in) in fix_fetched:
                continue
            ffd, fgaps = fetch_dist(
                dist, m.fixed_in, fetcher, store, budget=budget, offline=from_cache, python=target.minor
            )
            fix_fetched[(dist, m.fixed_in)] = ffd
            fetched.gaps.extend(fgaps)
        note(f"fetching {len(rest_pairs)} remaining wheels")
        rest = fetch_dists(
            rest_pairs, fetcher, store, locks=locks, req_hashes=req_hashes, budget=budget, offline=from_cache,
            python=target.minor,
        )
        fetched.dists.update(rest.dists)
        fetched.gaps.extend(rest.gaps)
        installed_gaps.extend(rest.gaps)
        gaps.extend(fetched.gaps)
        fetch_seconds = clock() - t_fetch

        # fix-commit diffs: fetched here, before the analysis clock starts
        t_fix = clock()
        if diff_fetcher is None and isinstance(fetcher, LocalDirFetcher):
            diff_fetcher = LocalDiffDir(fetcher.wheel_dir / "fix-commits")
        note("fetching fix-commit diffs")
        fix = FixContext(
            DiffStore(
                store, diff_fetcher, clock=clock,
                **({"no_source_reason": OFFLINE_REASON} if offline and diff_fetcher is None else {}),
            )
        )
        _prefetch_diffs(report, snapshot, fetched, fix_fetched, fix, gaps)
        fix_commit_seconds = clock() - t_fix

        # combined index
        t_comb = clock()
        analysis_start = t_comb
        dists = {d: fd.root for (d, _v), fd in fetched.dists.items() if fd.status == "fetched" and fd.root}
        note("building combined index")
        combined = build_combined(app_dir, dists, Path(scratch.name))
        gaps.extend(combined.gaps)
        for g in combined.gaps:
            if g.kind == "index_error":
                note(f"could not be analysed: {g.detail}")
        combine_seconds = clock() - t_comb
        try:
            note("computing import closure")
            closure = compute_closure(combined)
            gaps.extend(closure.gaps)
            metas = {
                d: read_dist_meta(fd.root)
                for (d, _v), fd in sorted(fetched.dists.items())
                if fd.status == "fetched" and fd.root
            }
            skipped_meta = {g.dist for g in fetched.gaps if g.kind == "metadata_skipped"}
            note("analysing advisories")
            findings, stats_extra, targets_seconds, query_seconds = _analyse(
                report.findings, snapshot, fetched, fix_fetched, combined, clock,
                analysis_start, analysis_seconds, max_advisories, fix, closure, metas, skipped_meta,
                installed_gaps, inventory.dependency_graph, target.marker_env,
            )
            gaps.extend(stats_extra.pop("gaps"))
            module_collisions = module_name_collisions(combined)
            combined_modules = len(combined.index.report.modules)
            combined_edges = len(combined.index.edges)
            link_counts = dict(combined.link_counts)
            index_errors, app_index_errors = len(combined.index_errors), combined.app_index_errors
            link_seconds = combined.link_seconds
            link_files_parsed = combined.link_files_parsed
            link_files_skipped = combined.link_files_skipped
        finally:
            combined.close()
    finally:
        scratch.cleanup()

    packages = [
        {
            "dist": e.dist,
            "version": e.version,
            "status": e.status.value,
            "wheel_status": _wheel_status(e, fetched),
        }
        for e in inventory.entries
    ]
    malicious = [
        {
            "advisory_id": mal.id,
            "aliases": _advisory_identity(snapshot, tuple(snapshot.groups[mal.group_id].ids))[1],
            "dist": mal.dist,
            "version": mal.version,
            "signal": mal.signal,
        }
        for mal in report.malicious
    ]
    qs = stats_extra.pop("query_seconds_list")
    stats = {
        "wheels_fetched": sum(1 for fd in fetched.dists.values() if fd.status == "fetched"),
        "wheels_no_wheel": sum(1 for fd in fetched.dists.values() if fd.status == "no_wheel"),
        "packages_to_index": len(dists),
        "index_errors": index_errors,
        "app_index_errors": app_index_errors,
        "combined_modules": combined_modules,
        "combined_edges": combined_edges,
        "link_edges": link_counts,
        "link_edges_total": sum(link_counts.values()),
        "link_seconds": link_seconds,
        "link_files_parsed": link_files_parsed,
        "link_files_skipped": link_files_skipped,
        "batch_setup_seconds": stats_extra["batch_setup_seconds"],
        "fix_commit_advisories": fix.advisories_with_commit,
        "fix_advisories_attributed": fix.advisories_attributed,
        "fix_diffs_fetched": fix.store.fetched,
        "fix_diffs_attempted": fix.store.attempted,
        "fix_diffs_cached": fix.store.cached,
        "fix_diffs_unavailable": dict(sorted(fix.store.unavailable.items())),
        "fix_hunks_attributed": fix.counters.get("hunks_attributed", 0),
        "fix_hunks_dropped": fix.counters.get("hunks_dropped", 0),
        **input_stats,
        "closure_path_mismatch": stats_extra["closure_path_mismatch"],
        "metadata_malformed_lines": sum(mt.malformed for mt in metas.values()),
        "module_name_collisions": module_collisions,
        "queries": stats_extra["queries"],
        "query_seconds_median": statistics.median(qs) if qs else 0.0,
        "query_seconds_max": max(qs) if qs else 0.0,
        "offline": offline,
        "max_deps": budget.max_dists,
        "timeout_seconds": analysis_seconds,
        "python_version": target.version,
        "python_version_source": target.source,
    }
    n_closure_gaps = closure_gaps(gaps)
    findings = [_finalize_level2(f, n_closure_gaps) for f in findings]
    note("done")
    return ScanResult(
        snapshot_date=snapshot.date.isoformat(),
        snapshot_sha256=snapshot.sha256,
        target_env=target.name,
        app_root=inventory.app_root,
        lead=report.lead,
        lockfile=inventory.lockfile,
        hint=inventory.hint,
        packages=packages,
        malicious=malicious,
        findings=findings,
        gaps=gaps,
        closure_complete=n_closure_gaps == 0,
        closure_gaps=n_closure_gaps,
        stats=stats,
        timings={
            "fetch_seconds": fetch_seconds,
            "fix_commit_seconds": fix_commit_seconds,
            "combine_seconds": combine_seconds,
            "build_seconds": combine_seconds,
            "targets_seconds": targets_seconds,
            "query_seconds": query_seconds,
            "total_seconds": clock() - t0,
        },
        notes=list(inventory.notes),
    )


def _finalize_level2(f: Finding, n_gaps: int) -> Finding:
    """Level-2 evidence and message carry the scan's final closure_complete / closure_gaps."""
    if f.reason_code != ReasonCode.NOT_IMPORTED_BY_APP_CODE.value or f.evidence is None:
        return f
    evidence = {"closure_complete": n_gaps == 0, "closure_gaps": n_gaps, **{
        k: v for k, v in f.evidence.items() if k not in ("closure_complete", "closure_gaps")}}
    unseen = evidence.get("possible_unseen_importers")
    message = render_message(ReasonCode.NOT_IMPORTED_BY_APP_CODE, closure_complete=n_gaps == 0,
                             unseen_importer=unseen[0]["dist"] if unseen else None, dist=f.dist)
    return dataclasses.replace(f, evidence=evidence, message=message)


def _leveled(f: Finding, m: MatchResult, closure: Closure, cnt, indexed: set) -> Finding:
    """Assign the evidence level, evidence object and message of an unknown that has none yet."""
    if f.evidence_level is not None:
        return f
    code = ReasonCode(f.reason_code)
    dist = canonicalize_name(f.dist)
    allowed = ALLOWED_LEVELS[code]
    if len(allowed) == 1:
        level = next(iter(allowed)).value
    else:  # SCAN_BUDGET: level 3 when T(adv) was built and the dist has a module in C(A), else level 4
        built = bool(f.targets) and bool(closure.modules_of(dist))
        level = (EvidenceLevel.MODULE_IMPORTED_BY_APP if built else EvidenceLevel.NO_TARGET_SYMBOL).value
    chain = closure.chain_to_dist(dist) if dist in indexed else None
    fields: dict[str, str] = {}
    if level == EvidenceLevel.MODULE_IMPORTED_BY_APP.value:
        in_closure = sorted({t.module for t in f.targets if t.module in closure.modules})
        evidence = {
            "import_chain": chain,
            "target_modules_in_closure": in_closure,
            "engine_reason_code": f.reason_code,
            "partial_path": None if f.partial_path is None else [e.to_dict() for e in f.partial_path],
        }
        if f.partial_path:
            target = f.partial_path[-1].callee
        else:
            target = f.targets[0].node_id if f.targets else ""
        # the module named in the message must be in C(A): the target's module when it is, else the
        # nearest module of the dist that the import chain reaches
        target_module = next((t.module for t in f.targets if t.node_id == target), target.split(":", 1)[0])
        if target_module in closure.modules:
            module = target_module
        elif chain:
            module = chain[-1]["module"]
        else:
            module = target_module
        fields = {"target": target, "module": module}
        if code is ReasonCode.PATH_TO_UNCONFIRMED_TARGET:
            fields["path"] = format_path(f.partial_path or [])
    else:
        evidence = {
            "why": f.reason_code,
            "named_count": cnt[0] if cnt else None,
            "changed_count": cnt[1] if cnt else None,
            "import_chain": chain,
        }
        fields = {"dist": f.dist, "version": f.version}
    if f.detail == OFFLINE_REASON:
        message = OFFLINE_MISS_MESSAGE
    elif f.detail and f.detail.startswith(INDEX_FAILED_PREFIX):
        message = render_index_failed(f.dist, f.detail.removeprefix(INDEX_FAILED_PREFIX))
    else:
        message = _render(code, fields)
    return dataclasses.replace(f, evidence_level=level, evidence=evidence, message=message)


def _render(code: ReasonCode, fields: dict[str, str]) -> str:
    names = {n for _, n, _, _ in string.Formatter().parse(TEMPLATES[code]) if n}
    return render_message(code, **{k: v for k, v in fields.items() if k in names})


def _wheel_status(entry, fetched) -> str:
    if entry.status is Status.MARKER_SKIPPED:
        return "marker_skipped"
    if entry.status is not Status.PINNED or not entry.dist:
        return "n/a"
    fd = fetched.dists.get((canonicalize_name(entry.dist), entry.version))
    return fd.status if fd else "not_fetched"


def _analyse(matches, snapshot, fetched, fix_fetched, combined: CombinedIndex, clock,
             analysis_start, analysis_seconds, max_advisories, fix: FixContext,
             closure: Closure, metas: dict[str, DistMeta], skipped_meta: set,
             installed_gaps: list[Gap], graph_of_deps: dict[str, tuple[str, ...]] | None, marker_env: dict[str, str]):
    gaps: list[Gap] = []
    t_targets = clock()

    def within_time() -> bool:
        return clock() - analysis_start < analysis_seconds

    ordered = sorted(matches, key=lambda m: (m.dist, m.version, _advisory_identity(snapshot, m.ids)[0]))
    ctx: QueryContext | None = None
    ctx_failure = ""
    try:
        ctx = make_context(combined)
        origins = combined.module_origins()
    except Exception as exc:
        ctx = None
        ctx_failure = type(exc).__name__
        origins = {}
        gaps.append(Gap("dist_error", None, f"shared analysis context: {ctx_failure}"))
    indexed = {o for o in origins.values() if o not in ("app", "?")}
    # Module-level edge reachability from C(A) over the same edge list Phase A/B query (index edges plus
    # scan-side link edges): a dist with a module in this set is never demoted to level 2.
    graph: dict[str, set[str]] = {}
    for e in combined.index.edges + combined.link_edges:
        graph.setdefault(e.caller_id.split(":", 1)[0], set()).add(e.callee_id.split(":", 1)[0])
    seen_mods = set(closure.modules)
    todo = list(seen_mods)
    while todo:
        for nxt in graph.get(todo.pop(), ()):
            if nxt not in seen_mods:
                seen_mods.add(nxt)
                todo.append(nxt)
    inbound = {origins[mod] for mod in seen_mods if origins.get(mod) not in (None, "app", "?")}
    mismatch: set[str] = set()
    counts: dict[tuple, list] = {}
    unseen: list[str] | None = None

    def level2_evidence(dist):
        nonlocal unseen
        own_skipped = dist in skipped_meta
        evidence = {"closure_complete": True, "closure_gaps": 0}
        if own_skipped:
            evidence.update(depended_on_by=None, dist_entry_points=None, metadata_unavailable="metadata_skipped")
        else:
            dep = depended_on_by(dist, metas, marker_env)
            evidence.update(depended_on_by=dep, dist_entry_points=dist_entry_points(dist, dep, metas))
        others = sorted(d for d in skipped_meta if d != dist)
        if others:
            evidence["metadata_unavailable_for"] = others
        if graph_of_deps is None:
            evidence.update(possible_unseen_importers=None, dependency_graph="unavailable")
        else:
            if unseen is None:
                unseen = unseen_dists(combined, closure, installed_gaps)
            evidence["possible_unseen_importers"] = possible_unseen_importers(dist, unseen, graph_of_deps)
        return evidence

    def is_level2(m):
        dist = canonicalize_name(m.dist)
        fd = fetched.dists.get((dist, m.version))
        if fd is None or fd.status != "fetched" or dist not in indexed or closure.modules_of(dist):
            return False
        if dist in inbound:
            mismatch.add(dist)
            return False
        return True

    installed_cache: dict[str, object] = {}
    fixed_cache: dict[tuple[str, str], tuple[object, Path] | None] = {}
    diff_failed: set[tuple[str, str]] = set()
    fix_cut: dict[tuple[str, str], str] = {}
    per: list[tuple[MatchResult, tuple, list[Target], bool, Finding | None]] = []

    def done(m, identity, code, detail=None):
        per.append((m, identity, [], False, _unknown(identity, m, code, detail=detail)))

    def step(m, identity):
        dist = canonicalize_name(m.dist)
        if m.fixed_in == NO_FIX:
            return done(m, identity, ReasonCode.NO_FIX_VERSION)
        fd = fetched.dists.get((dist, m.version))
        if fd is not None and fd.status == "budget":
            return done(m, identity, ReasonCode.SCAN_BUDGET,
                        f"installed wheel {dist}=={m.version} not fetched: {fd.reason or 'fetch budget reached'}")
        if fd is not None and fd.status == "not_fetched_offline":
            return done(m, identity, ReasonCode.NO_CANDIDATE, OFFLINE_REASON)
        if fd is not None and fd.error:
            return done(m, identity, ReasonCode.NO_CANDIDATE,
                        f"fetch failed: {fd.error} during installed wheel fetch")
        if fd is None or fd.status != "fetched":
            return done(m, identity, ReasonCode.NO_WHEEL)
        if dist in combined.index_errors:
            return done(m, identity, ReasonCode.NO_CANDIDATE, INDEX_FAILED_PREFIX + combined.index_errors[dist])
        if not within_time():
            return done(m, identity, ReasonCode.SCAN_BUDGET,
                        f"not analysed: analysis time cap reached ({analysis_seconds:.0f} s)")
        if dist not in installed_cache:
            mods = {mod for mod, o in origins.items() if o == dist}
            try:
                installed_cache[dist] = symbols_from_tables(combined.index.symbol_index, mods)
            except Exception as exc:
                installed_cache[dist] = None
                gaps.append(Gap("dist_error", dist, f"{dist}=={m.version}: {type(exc).__name__} while indexing"))
        installed = installed_cache[dist]
        if installed is None:
            return done(m, identity, ReasonCode.NO_CANDIDATE)
        ckey = (identity[0], dist, m.version)
        try:
            adv_text = "\n".join(
                f"{r.summary}\n{r.details}" for r in (snapshot.records.get(i) for i in m.ids) if r is not None)
            named_set = named_names(adv_text)
            counts[ckey] = [sum(1 for k, s in installed.defs.items()
                                if s.kind.name != "CLASS" and named_set.matches(k[0], k[1])), None]
        except Exception:
            counts[ckey] = [None, None]
        fkey = (dist, m.fixed_in)
        if fkey not in fixed_cache:
            ffd = fix_fetched[fkey]
            fixed_cache[fkey] = None
            if ffd.status == "budget":
                fix_cut[fkey] = ffd.reason or "fetch budget reached"
            if ffd.status == "fetched" and ffd.root:
                try:
                    fixed_cache[fkey] = (symbols_from_tree(ffd.root), ffd.root)
                except Exception as exc:
                    gaps.append(Gap("dist_error", dist, f"{dist}=={m.fixed_in}: {type(exc).__name__} while indexing"))
                    diff_failed.add(fkey)
        fixed = fixed_cache[fkey]
        if fixed is None:
            if fkey in fix_cut:
                return done(m, identity, ReasonCode.SCAN_BUDGET,
                            f"fix wheel {dist}=={m.fixed_in} not fetched: {fix_cut[fkey]}")
            ffd = fix_fetched[fkey]
            if ffd.status == "not_fetched_offline":
                return done(m, identity, ReasonCode.NO_CANDIDATE, OFFLINE_REASON)
            if ffd.error:
                return done(m, identity, ReasonCode.NO_CANDIDATE,
                            f"fetch failed: {ffd.error} during fix wheel fetch ({dist}=={m.fixed_in})")
            return done(m, identity, ReasonCode.NO_CANDIDATE if fkey in diff_failed else ReasonCode.NO_WHEEL_FOR_FIX)
        if not within_time():
            return done(m, identity, ReasonCode.SCAN_BUDGET,
                        f"not analysed: analysis time cap reached ({analysis_seconds:.0f} s)")
        try:
            diff = diff_symbols(installed, fixed[0])
            counts[ckey][1] = sum(1 for _k, kind in diff.changes if kind in ("changed", "removed"))
            text = "\n".join(
                f"{r.summary}\n{r.details}" for r in (snapshot.records.get(i) for i in m.ids) if r is not None
            )
            commits = _commits_of(snapshot, m)
            changed_by_fix: set = set()
            if commits:
                try:
                    changed_by_fix = fix_changed(fix.diffs(commits), fd.root, fixed[1], installed, fix.counters)
                except Exception as exc:
                    gaps.append(Gap("fix_commit_unavailable", dist,
                                    f"{identity[0]}: error: {type(exc).__name__} while attributing"))
                if changed_by_fix:
                    fix.advisories_attributed += 1
            targets, truncated = resolve_targets(
                diff.changes, installed, combined, dist, named_names(text),
                frozenset(changed_by_fix), tuple(c.sha for c in commits),
            )
            native = (
                not targets and not diff.py_changed and non_py_changed(fd.root, fixed[1])
            )
            pin_fix = (
                not targets and not diff.py_changed and not native
                and requires_changed(read_dist_meta(fd.root), read_dist_meta(fixed[1]))
            )
        except Exception as exc:
            gaps.append(Gap("dist_error", dist, f"{dist}=={m.version}: {type(exc).__name__} while diffing"))
            return done(m, identity, ReasonCode.NO_CANDIDATE)
        if not targets:
            if native:
                return done(m, identity, ReasonCode.NATIVE_ONLY_CHANGE)
            return done(m, identity, ReasonCode.DEPENDENCY_PIN_FIX if pin_fix else ReasonCode.NO_CANDIDATE)
        per.append((m, identity, targets, truncated, None))

    def failed(m, identity, exc, phase, targets=None, truncated=False):
        gaps.append(Gap("dist_error", canonicalize_name(m.dist),
                        f"{identity[0]}: {type(exc).__name__} during {phase}"))
        return _unknown(identity, m, ReasonCode.NO_CANDIDATE, targets=targets, truncated=truncated,
                        detail=f"analysis failed: {type(exc).__name__} during {phase}")

    for m in ordered:
        identity = _advisory_identity(snapshot, m.ids)
        size = len(per)
        try:
            if is_level2(m):
                f2 = _unknown(identity, m, ReasonCode.NOT_IMPORTED_BY_APP_CODE)
                f2 = dataclasses.replace(
                    f2, evidence_level=EvidenceLevel.PACKAGE_INSTALLED_NOT_IMPORTED.value,
                    evidence=level2_evidence(canonicalize_name(m.dist)),
                    message=render_message(ReasonCode.NOT_IMPORTED_BY_APP_CODE, dist=m.dist))
                per.append((m, identity, [], False, f2))
                continue
            step(m, identity)
        except Exception as exc:
            del per[size:]
            per.append((m, identity, [], False, failed(m, identity, exc, "target analysis")))
    targets_seconds = clock() - t_targets

    t_query = clock()
    # Phase A: exact-node lookup for every advisory; never cut by the budget.
    results: dict[int, Finding] = {}
    pending: list[int] = []
    for i, (m, identity, targets, truncated, finished) in enumerate(per):
        if finished is not None:
            results[i] = finished
        elif ctx is None:
            results[i] = _unknown(identity, m, ReasonCode.NO_CANDIDATE, targets=targets, truncated=truncated,
                                  detail=f"analysis context unavailable: {ctx_failure}")
        else:
            try:
                hit = exact_lookup(ctx, targets)
                weak = None if hit is not None else unconfirmed_lookup(ctx, targets)
            except Exception as exc:
                results[i] = failed(m, identity, exc, "exact lookup", targets, truncated)
                continue
            if hit is not None:
                results[i] = _proven(identity, m, hit, targets, truncated)
            else:
                if weak is None:
                    pending.append(i)
                else:
                    results[i] = _unknown(
                        identity, m, ReasonCode.PATH_TO_UNCONFIRMED_TARGET, targets=targets, truncated=truncated,
                        partial=weak.path,
                        detail=(
                            f"Your code calls `{weak.target.node_id}`, but the advisory does not both name it "
                            "and change it in the fix, so we do not claim the vulnerable function is reached: "
                            f"`{format_path(weak.path)}`."
                        ),
                    )

    # Phase B: engine reason queries, clock checked before each one.
    # The advisory cap counts only advisories that still need a query.
    for n, i in enumerate(pending):
        m, identity, targets, truncated, _ = per[i]
        res = None
        why = f"advisory cap reached ({max_advisories} per scan)"
        try:
            if n < max_advisories:
                res = derive_reason(ctx, targets, within_time, clock)
                why = f"analysis time cap reached ({analysis_seconds:.0f} s)"
        except Exception as exc:
            results[i] = failed(m, identity, exc, "reason query", targets, truncated)
            continue
        if res is None:
            results[i] = _unknown(identity, m, ReasonCode.SCAN_BUDGET, targets=targets, truncated=truncated,
                                  detail=f"not analysed: {why}")
        else:
            results[i] = _unknown(identity, m, res.code, targets=targets, detail=res.detail,
                                  partial=res.partial_path, truncated=truncated)
    findings = []
    for i in range(len(per)):
        m, identity = per[i][0], per[i][1]
        findings.append(_leveled(results[i], m, closure, counts.get((identity[0], canonicalize_name(m.dist), m.version)),
                                 indexed))
    query_seconds = clock() - t_query
    qn = ctx.queries if ctx else 0
    ql = ctx.query_seconds if ctx else []
    return findings, {"gaps": gaps, "closure_path_mismatch": len(mismatch), "queries": qn, "query_seconds_list": ql,
                              "batch_setup_seconds": ctx.setup_seconds if ctx else 0.0}, targets_seconds, query_seconds
