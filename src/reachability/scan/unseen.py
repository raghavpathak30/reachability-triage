"""Dists the scan could not analyse that may import a level-2 dist (DECISIONS §34 items 2-3).

Reads the closure, the combined index's import tables and the inventory's dependency graph;
it changes none of them. Source is read as text and parsed with `ast`, never imported or run.
"""

from collections import deque
from collections.abc import Iterable, Mapping

from packaging.utils import canonicalize_name

from reachability.scan.closure import _NEEDS_EXTRA_PASS, Closure, _extra_imports
from reachability.scan.combined import CombinedIndex
from reachability.scan.models import Gap

UNSEEN_GAP_KINDS = frozenset({"budget", "no_wheel", "metadata_skipped", "not_fetched_offline"})


def _prefixes(dotted: str) -> list[str]:
    parts = dotted.split(".")
    return [".".join(parts[: i + 1]) for i in range(len(parts))]


def unresolved_import_names(combined: CombinedIndex, closure: Closure) -> set[str]:
    """Every dotted prefix, normalised as a dist name, of an absolute import in C(A) that resolves to no module."""
    report = combined.index.report
    records = {m.dotted_name: m for m in report.modules}
    roots = {name.split(".")[0] for name in records}
    names: set[str] = set()
    for module in closure.modules:
        table = report.import_tables.get(module)
        if table is None:
            continue
        aliases = list(table.aliases)
        stars = list(table.star_imports)
        try:
            source = records[module].file_path.read_text()
        except (OSError, UnicodeDecodeError):
            source = ""
        if _NEEDS_EXTRA_PASS.search(source):
            more_aliases, more_stars = _extra_imports(records[module], source, roots)
            aliases += more_aliases
            stars += more_stars
        imported = [
            f"{base}.{a.target_symbol}" if a.target_symbol else base
            for a in aliases
            if not a.type_checking_only and not a.is_relative and (base := a.resolved_absolute or a.target_module)
        ]
        imported += [s.resolved_absolute for s in stars if s.resolved_absolute]
        for dotted in imported:
            prefixes = _prefixes(dotted)
            if not any(p in records for p in prefixes):
                names.update(canonicalize_name(p) for p in prefixes)
    return names


def unseen_dists(combined: CombinedIndex, closure: Closure, installed_gaps: Iterable[Gap]) -> list[str]:
    """Sorted dists with a gap about their installed wheel that are imported from C(A)."""
    gapped = {canonicalize_name(g.dist) for g in installed_gaps if g.kind in UNSEEN_GAP_KINDS and g.dist}
    if not gapped:
        return []
    imported = closure.dists_in_closure() | unresolved_import_names(combined, closure)
    return sorted(gapped & imported)


def shortest_chain(graph: Mapping[str, tuple[str, ...]], start: str, goal: str) -> list[str] | None:
    """The shortest dependency chain start -> ... -> goal (ties: alphabetical), or None."""
    parent: dict[str, str | None] = {start: None}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == goal:
            chain = [node]
            while (up := parent[chain[-1]]) is not None:
                chain.append(up)
            return chain[::-1]
        for dep in sorted(graph.get(node, ())):
            if dep not in parent:
                parent[dep] = node
                queue.append(dep)
    return None


def possible_unseen_importers(dist: str, unseen: list[str], graph: Mapping[str, tuple[str, ...]]) -> list[dict]:
    out = []
    for other in unseen:
        chain = shortest_chain(graph, other, dist) if other != dist else None
        if chain is not None:
            out.append({"dist": other, "chain": chain})
    return out
