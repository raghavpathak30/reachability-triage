"""The app import closure C(A) (PHASE_APP_SCAN §2.3, DECISIONS §32).

C(A) is built from the combined index's import tables only; nothing is imported or run.
"""

from collections import deque
from dataclasses import dataclass, field

from reachability.scan.combined import CombinedIndex
from reachability.scan.models import Gap


@dataclass(frozen=True)
class Hop:
    module: str  # the imported module
    file: str  # the importing file (display path)
    lineno: int

    def to_dict(self) -> dict:
        return {"module": self.module, "file": self.file, "lineno": self.lineno}


@dataclass
class Closure:
    modules: dict[str, Hop | None] = field(default_factory=dict)  # module -> the hop that first reached it
    parent: dict[str, str | None] = field(default_factory=dict)
    origins: dict[str, str] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)

    def dist_of(self, module: str) -> str | None:
        origin = self.origins.get(module)
        return None if origin in (None, "app") else origin

    def dists_in_closure(self) -> set[str]:
        return {d for d in (self.dist_of(m) for m in self.modules) if d}

    def modules_of(self, dist: str) -> list[str]:
        return sorted(m for m in self.modules if self.dist_of(m) == dist)

    def chain_to(self, module: str) -> list[Hop]:
        chain: list[Hop] = []
        node: str | None = module
        while node is not None:
            hop = self.modules.get(node)
            if hop is not None:
                chain.append(hop)
            node = self.parent.get(node)
        chain.reverse()
        return chain

    def chain_to_dist(self, dist: str) -> list[dict] | None:
        """One shortest import chain from an app module to a module of `dist` in C(A), or None."""
        best: list[Hop] | None = None
        for module in self.modules_of(dist):
            chain = self.chain_to(module)
            if best is None or len(chain) < len(best):
                best = chain
        return None if best is None else [h.to_dict() for h in best]


def module_name_collisions(combined: CombinedIndex) -> int:
    """Module names that more than one file has; one file per name is indexed."""
    return combined.duplicate_names


def compute_closure(combined: CombinedIndex) -> Closure:
    report = combined.index.report
    records = {m.dotted_name: m for m in report.modules}
    closure = Closure(origins=combined.module_origins())

    def owners(dotted: str | None) -> list[str]:
        if not dotted:
            return []
        parts = dotted.split(".")
        return [p for p in (".".join(parts[: i + 1]) for i in range(len(parts))) if p in records]

    queue: deque[str] = deque()

    def reach(module: str, importer: str, lineno: int) -> None:
        if module in closure.modules:
            return
        file = combined.display_path(records[importer].file_path)
        closure.modules[module] = Hop(module, file, lineno)
        closure.parent[module] = importer
        queue.append(module)

    for name in sorted(combined.app_modules):
        closure.modules[name] = None
        closure.parent[name] = None
        queue.append(name)

    unresolved: set[tuple[str, int]] = set()

    def unresolved_gap(module: str, lineno: int) -> None:
        if (module, lineno) in unresolved:
            return
        unresolved.add((module, lineno))
        closure.gaps.append(
            Gap(
                "unresolved_relative_import",
                closure.dist_of(module),
                f"{combined.display_path(records[module].file_path)}:{lineno}: relative import escapes the package root",
            )
        )

    while queue:
        module = queue.popleft()
        table = report.import_tables.get(module)
        if table is None:
            continue
        for alias in table.aliases:
            if alias.type_checking_only:
                continue
            if alias.is_relative and alias.resolved_absolute is None:
                unresolved_gap(module, alias.lineno)
                continue
            bases = [alias.resolved_absolute or alias.target_module]
            if alias.via_reexport and not alias.is_relative:
                bases.append(alias.target_module)
            for base in bases:
                if not base:
                    continue
                for owner in owners(base):
                    reach(owner, module, alias.lineno)
                if alias.target_symbol:
                    for owner in owners(f"{base}.{alias.target_symbol}"):
                        reach(owner, module, alias.lineno)
        for star in table.star_imports:
            if star.resolved_absolute is None:
                unresolved_gap(module, star.lineno)
                continue
            for owner in owners(star.resolved_absolute):
                reach(owner, module, star.lineno)
    return closure
