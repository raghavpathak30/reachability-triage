#!/usr/bin/env python3
"""Engine eval: the 30 L5 fixtures, queried directly (DECISIONS §39 item 1).

    python scripts/run_engine_eval.py

Builds the index of each fixture with `build_repo_index` and asks `compute_reachability` for the labelled
sink. Ground truth is the fixture's own label.json. The gates and thresholds are those of
agent_docs/PHASE4_EVAL_PROTOCOL.md (G6 measured the removed agent loop and has no meaning here).

The gates tolerate some drift, so every verdict must also equal the one recorded from the archived agent
suite in tests/fixtures/engine_eval_verdicts.json. Exit code: 0 gates pass and no verdict differs, else 1.
"""

from __future__ import annotations

import json
import signal
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import measure_l5  # noqa: E402

from reachability.index.reachability import compute_reachability  # noqa: E402
from reachability.triage.index_adapter import build_repo_index  # noqa: E402

FIXTURE_ROOTS = (
    REPO_ROOT / "tests" / "fixtures" / "l5",
    REPO_ROOT / "tests" / "fixtures" / "l5_phase4",
)
RECORD_FILE = REPO_ROOT / "tests" / "fixtures" / "engine_eval_verdicts.json"
G2_MIN_CORRECT = 6
WALL_CLOCK_BUDGET_SECONDS = 10


class FixtureTimeoutError(RuntimeError):
    """One fixture ran past its wall-clock budget (G5)."""


def _on_alarm(_signum, _frame):
    raise FixtureTimeoutError(f"exceeded the {WALL_CLOCK_BUDGET_SECONDS}s wall-clock budget")


def discover_fixtures() -> list[Path]:
    return sorted(p for root in FIXTURE_ROOTS for p in measure_l5.discover_fixtures(root))


def recorded_verdicts() -> dict[str, str]:
    return json.loads(RECORD_FILE.read_text())["verdicts"]


def measure_fixture(fixture_dir: Path) -> dict:
    label = measure_l5.load_label(fixture_dir)
    row = {
        "id": fixture_dir.name,
        "target_module": None,
        "target_symbol": None,
        "verdict": None,
        "allowed_verdicts": label["allowed_verdicts"],
        "decidable": label["decidable"],
        "pass": False,
        "path": None,
        "reason": None,
        "error": None,
        "elapsed_seconds": None,
    }
    has_alarm = hasattr(signal, "SIGALRM")
    old_handler = None
    start = time.monotonic()
    try:
        if has_alarm:
            old_handler = signal.signal(signal.SIGALRM, _on_alarm)
            signal.alarm(WALL_CLOCK_BUDGET_SECONDS)
        module = measure_l5._module_dotted_name(label["sink"]["file"])
        index = build_repo_index(fixture_dir / "repo")
        symbol = measure_l5.resolve_target(index.symbol_index, module, label["sink"]["line"], fixture_dir.name)
        result = compute_reachability(module, symbol, index.entrypoints, index.edges, index.report)
        row.update(
            target_module=module,
            target_symbol=symbol,
            verdict=result.verdict.value,
            path=result.path,
            reason=result.reason,
        )
        row["pass"] = row["verdict"] in label["allowed_verdicts"]
    except Exception as exc:  # G5: a crash is a failed row, never a crashed harness
        row["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if has_alarm:
            signal.alarm(0)
            if old_handler is not None:
                signal.signal(signal.SIGALRM, old_handler)
    row["elapsed_seconds"] = round(time.monotonic() - start, 4)
    return row


def evaluate_gates(rows: list[dict]) -> dict:
    g1 = [r["id"] for r in rows if r["verdict"] == "not_reachable" and "not_reachable" not in r["allowed_verdicts"]]
    g2_pool = [r for r in rows if r["allowed_verdicts"] == ["not_reachable"]]
    g2_misses = [r["id"] for r in g2_pool if r["verdict"] != "not_reachable"]
    g3_pool = [r for r in rows if r["allowed_verdicts"] == ["reachable_only_from_tests"]]
    g3_misses = [r["id"] for r in g3_pool if r["verdict"] != "reachable_only_from_tests"]
    g5 = [r["id"] for r in rows if r["error"] is not None]
    gates = {
        "G1": {"pass": not g1, "offending_fixtures": g1},
        "G2": {
            "pass": len(g2_pool) - len(g2_misses) >= G2_MIN_CORRECT,
            "correct_count": len(g2_pool) - len(g2_misses),
            "total": len(g2_pool),
            "threshold": G2_MIN_CORRECT,
            "missed_fixtures": g2_misses,
        },
        "G3": {"pass": not g3_misses, "total": len(g3_pool), "failing_fixtures": g3_misses},
        "G4": {
            "reported_only": True,
            "fixtures": [r["id"] for r in rows if r["decidable"] and r["verdict"] == "unknown"],
        },
        "G5": {"pass": not g5, "crashed_fixtures": g5},
    }
    gates["overall_pass"] = all(gates[name]["pass"] for name in ("G1", "G2", "G3", "G5"))
    return gates


def verdict_drift(rows: list[dict], recorded: dict[str, str]) -> list[str]:
    """One line per fixture whose verdict is not the recorded one, or that only one side has."""
    got = {r["id"]: r["verdict"] for r in rows}
    out = []
    for fid in sorted(set(got) | set(recorded)):
        if fid not in got:
            out.append(f"{fid}: recorded {recorded[fid]}, not run")
        elif fid not in recorded:
            out.append(f"{fid}: not recorded, got {got[fid]}")
        elif got[fid] != recorded[fid]:
            out.append(f"{fid}: recorded {recorded[fid]}, got {got[fid]}")
    return out


def run_engine_eval() -> list[dict]:
    return [measure_fixture(d) for d in discover_fixtures()]


def main() -> int:
    rows = run_engine_eval()
    gates = evaluate_gates(rows)
    recorded = recorded_verdicts()
    drift = verdict_drift(rows, recorded)

    for r in rows:
        print(f"{r['id']:58} {str(r['verdict']):26} {'pass' if r['pass'] else 'FAIL'}")
        if r["error"]:
            print(f"    ERROR: {r['error']}")
    print()
    for name in ("G1", "G2", "G3", "G5"):
        detail = {k: v for k, v in gates[name].items() if k != "pass"}
        print(f"{name}: {'PASS' if gates[name]['pass'] else 'FAIL'} {detail}")
    print(f"G4 (reported only): {gates['G4']['fixtures']}")
    print(f"Recorded verdicts: {len(set(recorded) - {d.split(':', 1)[0] for d in drift})}/{len(recorded)} identical")
    for line in drift:
        print(f"    DIFFERS {line}")
    ok = gates["overall_pass"] and not drift
    print(f"Overall: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
