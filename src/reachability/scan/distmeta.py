"""Dist metadata for level-2 evidence (DECISIONS §32 item 3) and DEPENDENCY_PIN_FIX (§34 item 1).

`METADATA` and `entry_points.txt` are read as text only; nothing is imported or run.
"""

import re
from dataclasses import dataclass, field
from email.parser import Parser
from pathlib import Path

from packaging.markers import Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from reachability.scan.target import DEFAULT_TARGET

MARKER_ENV = DEFAULT_TARGET.marker_env

_EXTRA = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]|['"]([^'"]+)['"]\s*==\s*extra""")
_SECTION = re.compile(r"^\[([^\[\]]+)\]\s*$")
_ENTRY = re.compile(r"^([^=\s][^=]*?)\s*=\s*(\S.*)$")


@dataclass
class DistMeta:
    requires: list[Requirement] = field(default_factory=list)
    entry_points: list[tuple[str, str]] = field(default_factory=list)  # (group, name)
    malformed: int = 0
    found: bool = False
    metadata_read: bool = False
    malformed_requires: int = 0


def _parse_entry_points(text: str) -> tuple[list[tuple[str, str]], int]:
    out: list[tuple[str, str]] = []
    malformed = 0
    group: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        section = _SECTION.match(line)
        if section:
            group = section.group(1).strip()
            continue
        entry = _ENTRY.match(line)
        if group is None or entry is None:
            malformed += 1
            continue
        out.append((group, entry.group(1).strip()))
    return out, malformed


def read_dist_meta(root: Path) -> DistMeta:
    meta = DistMeta()
    infos = sorted(p for p in Path(root).glob("*.dist-info") if p.is_dir())
    if not infos:
        return meta
    info = infos[0]
    try:
        text = (info / "METADATA").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = None
    if text is not None:
        meta.found = meta.metadata_read = True
        for line in Parser().parsestr(text, headersonly=True).get_all("Requires-Dist") or []:
            try:
                meta.requires.append(Requirement(" ".join(str(line).split())))
            except InvalidRequirement:
                meta.malformed += 1
                meta.malformed_requires += 1
    try:
        ep_text = (info / "entry_points.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        ep_text = None
    if ep_text is not None:
        meta.found = True
        meta.entry_points, bad = _parse_entry_points(ep_text)
        meta.malformed += bad
    return meta


def _requires_set(meta: DistMeta) -> set[tuple[str, str, str]]:
    return {(canonicalize_name(r.name), str(r.specifier), str(r.marker or "")) for r in meta.requires}


def requires_changed(old: DistMeta, new: DistMeta) -> bool:
    """True if both METADATA files were read in full and their Requires-Dist sets differ (§34 item 1)."""
    if not all(m.metadata_read and not m.malformed_requires for m in (old, new)):
        return False
    return _requires_set(old) != _requires_set(new)


def marker_true(marker: Marker | None, env: dict[str, str] = MARKER_ENV) -> bool:
    """The marker for the scan's target environment; every `extra == "..."` clause counts as true."""
    if marker is None:
        return True
    extras = {a or b for a, b in _EXTRA.findall(str(marker))}
    try:
        return any(marker.evaluate(dict(env, extra=extra)) for extra in ("", *sorted(extras)))
    except Exception:  # an unevaluable marker keeps the requirement, as inventory.marker_applies does
        return True


def requirement_applies(req: Requirement, env: dict[str, str] = MARKER_ENV) -> bool:
    return marker_true(req.marker, env)


def depended_on_by(dist: str, metas: dict[str, DistMeta], env: dict[str, str] = MARKER_ENV) -> list[str]:
    name = canonicalize_name(dist)
    out = []
    for other, meta in sorted(metas.items()):
        if canonicalize_name(other) == name:
            continue
        if any(canonicalize_name(r.name) == name and requirement_applies(r, env) for r in meta.requires):
            out.append(other)
    return out


def dist_entry_points(dist: str, depended: list[str], metas: dict[str, DistMeta]) -> list[str]:
    out: set[str] = set()
    for owner in [dist, *depended]:
        meta = metas.get(owner)
        if meta:
            out.update(f"{owner}:{group}:{name}" for group, name in meta.entry_points)
    return sorted(out)
