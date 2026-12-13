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
