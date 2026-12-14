import json
from typing import Any

from reachability.scan.models import ScanResult
from reachability.scan.rank import group_counts, group_of, ranked, sorted_dist_rows, sorted_gaps
from reachability.scan.reasons import ReasonCode
from reachability.scan.textsafe import strip_control, strip_control_line

SCHEMA_VERSION = "0"


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return strip_control(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return value


def to_json_dict(result: ScanResult) -> dict[str, Any]:
    verdicts = {"reachable": 0, "reachable_only_from_tests": 0, "unknown": 0}
    reasons: dict[str, int] = {}
    evidence: dict[str, int] = {}
    for f in result.findings:
        verdicts[f.verdict] += 1
        if f.reason_code:
            reasons[f.reason_code] = reasons.get(f.reason_code, 0) + 1
        if f.evidence_level:
            evidence[f.evidence_level] = evidence.get(f.evidence_level, 0) + 1
    data = {
        "schema_version": SCHEMA_VERSION,
        "snapshot": {"date": result.snapshot_date, "sha256": result.snapshot_sha256},
        "target_env": result.target_env,
        "app_root": result.app_root,
        "import_closure_evaluated": True,
        "closure_complete": result.closure_complete,
        "closure_gaps": result.closure_gaps,
        "lead": result.lead,
        "inventory": {"lockfile": result.lockfile, "hint": result.hint, "packages": sorted_dist_rows(result.packages)},
        "malicious": sorted_dist_rows(result.malicious),
        "summary": {"verdicts": verdicts, "reasons": dict(sorted(reasons.items())), "evidence": evidence},
        "findings": ranked([f.to_dict() for f in result.findings]),
        "gaps": sorted_gaps([g.to_dict() for g in result.gaps]),
        "stats": result.stats,
        "timings": result.timings,
    }
    return _clean(data)


def render_json(result: ScanResult) -> str:
    return json.dumps(to_json_dict(result), indent=2, sort_keys=False) + "\n"


def _reason_summary(findings: list[dict[str, Any]], group: int) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        if group_of(f) == group:
            code = str(f.get("reason_code") or "")
            counts[code] = counts.get(code, 0) + 1
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return ", ".join(f"{code} {n}" for code, n in top)


def _block(f: dict[str, Any], group: int, out: list[str]) -> None:
    if group == 3:
        out.append(f"{f['advisory_id']} {f['dist']} {f['version']}: unknown ({f['reason_code']})")
        edges = f["partial_path"] or []
    else:
        out.append(f"{f['advisory_id']} {f['dist']} {f['version']}: {f['verdict']} (path_proven)")
        edges = f["path"] or []
    for e in edges:
        out.append(f"  {e['file']}:{e['lineno']} {e['caller']} -> {e['callee']}")
    if f["fixed_in"]:
        out.append(f"  fix: upgrade {f['dist']} {f['version']} -> {f['fixed_in']}")


def render_text(result: ScanResult, show_all: bool = False) -> str:
    d = to_json_dict(result)
    findings = d["findings"]
    out: list[str] = []
    if d["lead"]:
        out.append(d["lead"])
    out.append(f"advisories as of {d['snapshot']['date']}")
    stats = d["stats"]
    if "python_version" in stats:
        out.append(f"target Python {stats['python_version']} ({stats['python_version_source']})")
    for label, count in group_counts(findings):
        group = int(label.split()[1])
        line = f"{label}: {count}"
        if group >= 4 and count:
            line += f" ({_reason_summary(findings, group)})"
        out.append(line)
    s = d["summary"]["verdicts"]
    out.append(
        f"{len(findings)} advisories matched on pinned packages: "
        f"{s['reachable']} reachable, {s['reachable_only_from_tests']} reachable only from tests, "
        f"{s['unknown']} unknown"
    )
    if d["malicious"]:
        out.append("malicious packages:")
        for m in d["malicious"]:
            out.append(f"  {m['advisory_id']} {m['dist']} {m['version']} ({m['signal']})")
    for f in findings:
        group = group_of(f)
        if group <= 3:
            _block(f, group, out)
    if show_all:
        rest = [f for f in findings if group_of(f) > 3]
        if rest:
            out.append("other findings (--all):")
            for f in rest:
                out.append(
                    f"  {f['advisory_id']} {f['dist']} {f['version']}: "
                    f"{f['reason_code'] or f['verdict']} ({f['evidence_level']})"
                )
    levels = d["summary"]["evidence"]
    if levels:
        out.append("evidence levels:")
        for level in sorted(levels):
            out.append(f"  {level}: {levels[level]}")
    unknown = [f for f in d["findings"] if f["verdict"] == "unknown"]
    out.append(f"unknown: {len(unknown)}")
    counts: dict[str, int] = {}
    for f in unknown:
        counts[f["reason_code"]] = counts.get(f["reason_code"], 0) + 1
    for code in sorted(counts):
        out.append(f"  {code}: {counts[code]}")
    cut = [f for f in unknown if f["reason_code"] == ReasonCode.SCAN_BUDGET.value]
    if cut:
        out.append("analysis budget reached; not analysed: " + ", ".join(f["advisory_id"] for f in cut))
    budget_gaps = [g for g in d["gaps"] if g["kind"] == "budget"]
    if budget_gaps:
        out.append("fetch budget reached; not fetched: " + ", ".join(str(g["dist"]) for g in budget_gaps))
    if stats.get("index_errors"):
        out.append(
            f"{stats['index_errors']} of {stats['packages_to_index']} packages could not be analysed "
            "(index_error gaps: see --verbose or --format json)"
        )
    if n := stats.get("app_index_errors"):
        out.append(f"{n} app file{'' if n == 1 else 's'} could not be analysed (see --verbose or --format json)")
    if d["closure_complete"]:
        out.append("closure complete")
    else:
        out.append(f"closure incomplete: {d['closure_gaps']} gaps (see --format json)")
    return "\n".join(strip_control_line(line) for line in out) + "\n"

