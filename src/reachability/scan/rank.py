from typing import Any


def group_of(f: dict[str, Any]) -> int:
    verdict = f.get("verdict")
    if verdict == "reachable":
        return 1
    if verdict == "reachable_only_from_tests":
        return 2
    level = f.get("evidence_level")
    if verdict == "unknown" and f.get("reason_code") == "PATH_TO_UNCONFIRMED_TARGET":
        return 3
    if level == "module_imported_by_app":
        return 4
    if level == "no_target_symbol":
        return 5
    if level == "package_installed_not_imported":
        return 6
    return 7


def ranked(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (group_of(f), f.get("dist") or "", f.get("advisory_id") or ""))


GROUP_NAMES = {
    1: "reachable",
    2: "reachable only from tests",
    3: "unknown (PATH_TO_UNCONFIRMED_TARGET)",
    4: "module imported by app",
    5: "no target symbol",
    6: "package installed not imported",
}


def group_counts(findings: list[dict[str, Any]]) -> list[tuple[str, int]]:
    counts = {n: 0 for n in GROUP_NAMES}
    for f in findings:
        counts[group_of(f)] = counts.get(group_of(f), 0) + 1
    return [(f"group {n} {GROUP_NAMES.get(n, 'other')}", c) for n, c in sorted(counts.items()) if n <= 6 or c]
