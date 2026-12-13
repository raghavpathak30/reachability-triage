#!/usr/bin/env python3
"""App-scan eval: the rows and rules G1-G8 of agent_docs/PHASE_APP_SCAN.md §4 (readings: DECISIONS §35 item 7).

    python scripts/run_scan_eval.py --lane=miniature
    python scripts/run_scan_eval.py --lane=real [--wheel-cache DIR]

miniature: stand-in wheels from the repo, every network call blocked and counted (G6).
real: the same apps and records with the PyPI wheels pinned in tests/fixtures/app_scan/eval/real_wheels.json,
downloaded from files.pythonhosted.org and checked by sha256. Fix-commit diffs come from the repo on both lanes.

Prints one line per row and one per gate. Exit code: 0 all hard gates pass, 1 a hard gate fails. `--json FILE`
also writes every finding. Wheels are unzipped and parsed, never installed or imported.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import socket
import sys
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import materialize_scan_fixture as mat  # noqa: E402

from reachability.scan.fetch import Fetcher, LocalDirFetcher, PyPIFetcher  # noqa: E402
from reachability.scan.fixcommit import LocalDiffDir  # noqa: E402
from reachability.scan.inventory import build_inventory  # noqa: E402
from reachability.scan.models import CLOSURE_GAP_KINDS, ScanResult  # noqa: E402
from reachability.scan.pipeline import run_scan  # noqa: E402
from reachability.scan.reasons import ALLOWED_LEVELS, EvidenceLevel, ReasonCode  # noqa: E402
from reachability.scan.render import render_json, render_text  # noqa: E402

EVAL_DIR = mat.EVAL_DIR
PINS_FILE = EVAL_DIR / "real_wheels.json"
ROW_ORDER = (
    "E1", "E1b", "E1r", "E2", "E3", "E3r", "E4", "E4w", "E5", "E6", "M1",
    "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9", "T10",
)
G3_REQUIRED = "E1b"
G3_REPORTED = ("E1b", "E1r", "E3r", "E5", "T8")
PATH_PROVEN = EvidenceLevel.PATH_PROVEN.value
GATES = {
    "G1": "zero not_reachable",
    "G2": "verdict, evidence level and reason code in the row's allowed sets",
    "G3": "E1b path_proven; every path_proven ends in true_symbols",
    "G4": "distribution (reported)",
    "G5": "inventory exact",
    "G6": "zero network access (miniature lane)",
    "G7": "malicious rows only in `malicious`",
    "G8": "summary lead exact",
}


class ScanEvalError(RuntimeError):
    """The eval itself cannot run as specified (missing label, missing pin)."""


class NetworkBlocked(RuntimeError):
    """A network call on the miniature lane."""


@contextmanager
def network_blocked() -> Iterator[list[str]]:
    """Make every connect and name lookup raise; yields the list of attempts (the scan swallows exceptions)."""
    attempts: list[str] = []

    def blocker(name: str):
        def blocked(*args, **_kwargs):
            attempts.append(f"{name}{tuple(a for a in args if not isinstance(a, socket.socket))!r}")
            raise NetworkBlocked(f"network blocked on the miniature lane: {name}")

        return blocked

    targets = [(socket.socket, n) for n in ("connect", "connect_ex", "sendto")]
    targets += [(socket, n) for n in ("create_connection", "getaddrinfo", "gethostbyname")]
    saved = [(obj, name, name in vars(obj), getattr(obj, name)) for obj, name in targets]
    for obj, name in targets:
        setattr(obj, name, blocker(name))
    try:
        yield attempts
    finally:
        for obj, name, own, value in saved:
            if own:
                setattr(obj, name, value)
            else:
                delattr(obj, name)


class PinnedFetcher:
    """Real-wheel lane: answers the PyPI JSON query from the pins and downloads only pinned wheels.

    `fetch_dist` turns any exception into a gap, so a missing pin is also recorded in `errors`,
    which fails the row.
    """

    def __init__(self, wheels: dict[str, dict], cache: Path, inner: Fetcher | None = None):
        self.wheels = wheels
        self.cache = cache
        self.inner = inner if inner is not None else PyPIFetcher()
        self.by_url = {w["url"]: w for w in wheels.values() if "url" in w}
        self.errors: list[str] = []

    def _fail(self, text: str):
        self.errors.append(text)
        raise ScanEvalError(text)

    def get_json(self, url: str) -> dict:
        _pypi, dist, version, _json = urlsplit(url).path.strip("/").split("/")
        pin = self.wheels.get(f"{unquote(dist)}=={unquote(version)}")
        if pin is None:
            self._fail(f"no pin for {unquote(dist)}=={unquote(version)}")
        if "no_wheel" in pin:
            return {"urls": []}
        return {"urls": [{"filename": pin["filename"], "url": pin["url"], "packagetype": "bdist_wheel",
                          "digests": {"sha256": pin["sha256"]}}]}

    def download(self, url: str, dest: Path, *, max_bytes: int, deadline_seconds: float) -> None:
        pin = self.by_url.get(url)
        if pin is None:
            self._fail(f"download of an unpinned URL: {url}")
        cached = self.cache / pin["filename"]
        if not cached.is_file():
            try:
                self.inner.download(url, dest, max_bytes=max_bytes, deadline_seconds=deadline_seconds)
            except Exception as exc:
                self._fail(f"{pin['filename']}: download failed: {type(exc).__name__}: {exc}")
            if hashlib.sha256(dest.read_bytes()).hexdigest() != pin["sha256"]:
                self._fail(f"{pin['filename']}: sha256 is not the pinned one")
            self.cache.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dest, cached)
            return
        shutil.copyfile(cached, dest)
        if hashlib.sha256(dest.read_bytes()).hexdigest() != pin["sha256"]:
            self._fail(f"{pin['filename']}: cached file's sha256 is not the pinned one")


@dataclass
class RowReport:
    row: str
    failures: dict[str, list[str]] = field(default_factory=dict)  # gate -> messages
    notes: list[str] = field(default_factory=list)  # label differences no G rule covers
    findings: list[dict] = field(default_factory=list)
    g3: str | None = None  # one sentence for the G3 rows
    result: dict | None = None

    def fail(self, gate: str, message: str) -> None:
        self.failures.setdefault(gate, []).append(message)


def load_label(row: str) -> dict:
    path = EVAL_DIR / row / "label.json"
    if not path.is_file():
        raise ScanEvalError(f"row {row} has no label.json")
    return json.loads(path.read_text())


def allowed_codes(level: str) -> set[str | None]:
    """Reason codes the registry permits for an evidence level; path_proven has none."""
    if level == PATH_PROVEN:
        return {None}
    return {code.value for code, levels in ALLOWED_LEVELS.items() if EvidenceLevel(level) in levels}


def inventory_rows(app: Path) -> list[tuple[str, str | None, str]]:
    entries = build_inventory(app).entries
    return sorted(
        ((e.dist if e.dist is not None else f"(unnamed line {e.line})", e.version, e.status.value) for e in entries),
        key=repr,
    )


def check_row(row: str, label: dict, res: ScanResult, inventory: list[tuple[str, str | None, str]]) -> RowReport:
    """Apply G1-G3, G5, G7 and G8 to one row's scan."""
    rep = RowReport(row, findings=[f.to_dict() for f in res.findings])

    # G1
    if "not_reachable" in render_json(res) or "not_reachable" in render_text(res):
        rep.fail("G1", "not_reachable in the output")

    # G2
    expected = label["advisories"]
    ids = Counter(f.advisory_id for f in res.findings)
    for adv in sorted(expected.keys() - ids.keys()):
        rep.fail("G2", f"{adv}: no finding")
    for adv in sorted(ids.keys() - expected.keys()):
        rep.fail("G2", f"{adv}: a finding the label does not have")
    for adv, n in sorted(ids.items()):
        if n > 1:
            rep.fail("G2", f"{adv}: {n} findings")
    for f in res.findings:
        exp = expected.get(f.advisory_id)
        if exp is None:
            continue
        if f.verdict not in exp["verdict"]:
            rep.fail("G2", f"{f.advisory_id}: verdict {f.verdict} not in {exp['verdict']}")
        if f.evidence_level not in exp["evidence_level"]:
            rep.fail("G2", f"{f.advisory_id}: evidence_level {f.evidence_level} not in {exp['evidence_level']}")
        codes = set(exp["reason_code"]) if "reason_code" in exp else allowed_codes(f.evidence_level)
        if f.reason_code not in codes:
            rep.fail("G2", f"{f.advisory_id}: reason_code {f.reason_code} not in {sorted(codes, key=str)}")
        if f.reason_code == ReasonCode.SCAN_BUDGET.value:
            rep.fail("G2", f"{f.advisory_id}: SCAN_BUDGET never counts as a pass (DECISIONS §13)")
    if any(g.kind == "budget" for g in res.gaps):
        rep.fail("G2", "a budget gap never counts as a pass (DECISIONS §13)")

    # G3
    for f in res.findings:
        true = (expected.get(f.advisory_id) or {}).get("true_symbols", [])
        if f.evidence_level == PATH_PROVEN:
            end = f.path[-1].callee if f.path else None
            ok = end in true
            rep.g3 = f"path_proven, final callee {end} {'in' if ok else 'NOT in'} true_symbols"
            if not ok:
                rep.fail("G3", f"{f.advisory_id}: path_proven but the final callee {end} is not in true_symbols {true}")
        else:
            end = f", partial path ends at {f.partial_path[-1].callee}" if f.partial_path else ""
            rep.g3 = f"not path_proven ({f.evidence_level} / {f.reason_code}{end})"
    if row == G3_REQUIRED and not any(f.evidence_level == PATH_PROVEN for f in res.findings):
        rep.fail("G3", f"{row} is not path_proven")

    # G5
    want = sorted(((d, v["version"], v["status"]) for d, v in label["inventory"].items()), key=repr)
    if inventory != want:
        rep.fail("G5", f"inventory {inventory} is not {want}")
    reported = Counter((p["version"], p["status"]) for p in res.packages)
    if reported != Counter((v, s) for _d, v, s in want):
        rep.fail("G5", "the scan output's packages differ from the label")

    # G7
    malicious = sorted(m["advisory_id"] for m in res.malicious)
    if malicious != sorted(label["malicious"]):
        rep.fail("G7", f"malicious {malicious} is not {sorted(label['malicious'])}")
    for f in res.findings:
        if {f.advisory_id, *f.aliases} & set(label["malicious"]):
            rep.fail("G7", f"{f.advisory_id} is malicious and also a finding")

    # G8
    if res.lead != label["summary_lead"]:
        rep.fail("G8", f"lead {res.lead!r} is not {label['summary_lead']!r}")
    if label["summary_lead"] is not None and render_text(res).splitlines()[0] != label["summary_lead"]:
        rep.fail("G8", "the lead is not the first line of the text output")

    # Label fields no G rule names (DECISIONS §35 item 7f)
    if res.closure_complete is not label["closure_complete"]:
        rep.notes.append(f"closure_complete is {res.closure_complete}, label {label['closure_complete']}")
    kinds = sorted({g.kind for g in res.gaps if g.kind in CLOSURE_GAP_KINDS})
    if "closure_gap_kinds" in label and kinds != sorted(label["closure_gap_kinds"]):
        rep.notes.append(f"closure gap kinds {kinds}, label {sorted(label['closure_gap_kinds'])}")
    for key, wanted in label.get("evidence_contains", {}).items():
        for f in res.findings:
            missing = sorted(set(wanted) - set((f.evidence or {}).get(key) or ()))
            if missing:
                rep.notes.append(f"{f.advisory_id}: evidence {key} lacks {missing}")
    rep.result = {
        "lead": res.lead, "closure_complete": res.closure_complete, "packages": res.packages,
        "malicious": res.malicious, "gaps": [g.to_dict() for g in res.gaps],
        "stats": {k: v for k, v in res.stats.items() if "seconds" not in k},
    }
    return rep


def run_row(row: str, lane: str, workdir: Path, pins: dict, wheel_cache: Path) -> RowReport:
    label = load_label(row)
    if lane == "real" and row == "T9":
        r = mat.materialize_t9(workdir, click_sha256=pins["wheels"]["click==8.1.7"]["sha256"])
    else:
        r = mat.ALL_ROWS[row](workdir)
    local = LocalDirFetcher(r["wheels"])
    fetcher = PinnedFetcher(pins["wheels"], wheel_cache) if lane == "real" else local
    res = run_scan(
        r["app"], r["snapshot"], r["sha256"], fetcher, diff_fetcher=LocalDiffDir(Path(r["wheels"]) / "fix-commits")
    )
    rep = check_row(row, label, res, inventory_rows(r["app"]))
    if isinstance(fetcher, PinnedFetcher):
        for err in fetcher.errors:
            rep.fail("G2", f"real-wheel lane: {err}")
    return rep


def run_lane(lane: str, wheel_cache: Path | None = None) -> tuple[list[RowReport], list[str]]:
    """Scan every row; returns the row reports and the network attempts (miniature lane)."""
    pins = json.loads(PINS_FILE.read_text())
    reports: list[RowReport] = []

    def scan_all(tmp: Path) -> None:
        for row in ROW_ORDER:
            try:
                reports.append(run_row(row, lane, tmp / row, pins, wheel_cache or tmp / "wheel-cache"))
            except Exception as exc:  # a row that cannot be scanned is a failed row, not a lost run
                rep = RowReport(row)
                rep.fail("G2", f"the scan raised {type(exc).__name__}: {exc}")
                reports.append(rep)

    with tempfile.TemporaryDirectory(prefix="rscan-eval-") as tmp:
        if lane == "miniature":
            with network_blocked() as attempts:
                scan_all(Path(tmp))
        else:
            attempts = []
            scan_all(Path(tmp))
    return reports, attempts


def gate_results(reports: list[RowReport], lane: str, attempts: list[str]) -> dict[str, tuple[str, list[str]]]:
    out: dict[str, tuple[str, list[str]]] = {}
    for gate in GATES:
        if gate == "G4":
            levels = Counter(f["evidence_level"] for r in reports for f in r.findings)
            codes = Counter(str(f["reason_code"]) for r in reports for f in r.findings)
            out[gate] = ("REPORTED", [
                "levels: " + ", ".join(f"{k} {n}" for k, n in sorted(levels.items())),
                "reason codes: " + ", ".join(f"{k} {n}" for k, n in sorted(codes.items())),
            ])
        elif gate == "G6":
            if lane == "real":
                out[gate] = ("N/A", ["the real-wheel lane downloads pinned wheels"])
            else:
                out[gate] = ("FAIL" if attempts else "PASS", attempts)
        else:
            msgs = [f"{r.row}: {m}" for r in reports for m in r.failures.get(gate, [])]
            out[gate] = ("FAIL" if msgs else "PASS", msgs)
    return out


def render(reports: list[RowReport], gates: dict[str, tuple[str, list[str]]], lane: str) -> str:
    lines = [f"lane: {lane}; {len(reports)} rows", ""]
    for r in reports:
        status = "FAIL " + ",".join(sorted(r.failures)) if r.failures else "PASS"
        what = "; ".join(
            f"{f['advisory_id']} {f['verdict']} / {f['evidence_level']} / {f['reason_code'] or '-'}" for f in r.findings
        ) or "no findings"
        lines.append(f"{r.row:<4} {status:<8} {what}" + "".join(f" [label difference: {n}]" for n in r.notes))
    lines += ["", "G3 rows:"]
    lines += [f"  {r.row:<4} {r.g3 or 'no finding'}" for r in reports if r.row in G3_REPORTED]
    lines.append("")
    for gate, (status, msgs) in gates.items():
        lines.append(f"{gate} {status}: {GATES[gate]}")
        lines += [f"    {m}" for m in msgs]
    synth = sorted({f["advisory_id"] for r in reports for f in r.findings if f["advisory_id"].startswith("SYNTH-")})
    lines.append("")
    lines.append(f"synthetic advisories, not real coverage: {', '.join(synth) or 'none'}")
    failed = [g for g, (status, _m) in gates.items() if status == "FAIL"]
    lines.append(f"overall: {'FAIL (' + ', '.join(failed) + ')' if failed else 'PASS'}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lane", choices=["miniature", "real"], required=True)
    parser.add_argument("--wheel-cache", type=Path, default=None, help="real lane: keep the downloaded wheels here")
    parser.add_argument("--json", type=Path, default=None, help="write rows, findings and gates to this file")
    args = parser.parse_args(argv)
    reports, attempts = run_lane(args.lane, args.wheel_cache)
    gates = gate_results(reports, args.lane, attempts)
    sys.stdout.write(render(reports, gates, args.lane))
    if args.json is not None:
        doc = {
            "lane": args.lane,
            "gates": {g: {"status": s, "messages": m} for g, (s, m) in gates.items()},
            "rows": {
                r.row: {"failures": r.failures, "label_differences": r.notes, "g3": r.g3, "findings": r.findings,
                        "scan": r.result}
                for r in reports
            },
        }
        args.json.write_text(json.dumps(doc, indent=1) + "\n")
    return 1 if any(status == "FAIL" for status, _ in gates.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
