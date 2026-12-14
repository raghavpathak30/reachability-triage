#!/usr/bin/env python3
"""Pre-registered selection of advisories for the symbol dataset v0.1.

Reads an OSV PyPI snapshot zip (read only, nothing imported or run), applies the
rule in SELECTION.md, and writes selection.json. Stdlib only. Same inputs give
the same output.

Usage:
  python3 -I select_advisories.py SNAPSHOT_ZIP --repo REPO_DIR \
      --exclude-file OPEN_WEBUI_JSON [--exclude-file ...] --out selection.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import zipfile
from pathlib import Path

SEED = 20261213
N_PRIMARY = 25
N_RESERVE = 10
PUBLISHED_FROM = "2025-01-01"
PUBLISHED_TO = "2026-11-30"  # inclusive, compared on the date part

GHSA_RE = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
COMMIT_RE = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/commit/[0-9a-f]{7,40}/?$")
TEXT_SUFFIXES = {".md", ".json", ".txt", ".py", ".toml", ".yml", ".yaml"}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def excluded_ids(repo: Path, extra_files: list[Path]) -> set[str]:
    """Every GHSA id already seen: anywhere in the repo's text files, plus the given files."""
    seen: set[str] = set()
    for p in repo.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts) or not p.is_file():
            continue
        if p.suffix not in TEXT_SUFFIXES and not p.name.endswith(".py.txt"):
            continue
        try:
            seen.update(GHSA_RE.findall(p.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    for f in extra_files:
        seen.update(GHSA_RE.findall(f.read_text(encoding="utf-8", errors="replace")))
    return seen


def has_fixed_event(rec: dict) -> bool:
    for aff in rec.get("affected", []):
        if (aff.get("package") or {}).get("ecosystem") != "PyPI":
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") == "ECOSYSTEM" and any("fixed" in ev for ev in rng.get("events", [])):
                return True
    return False


def pypi_packages(rec: dict) -> list[str]:
    return sorted({(a.get("package") or {}).get("name", "") for a in rec.get("affected", [])
                   if (a.get("package") or {}).get("ecosystem") == "PyPI"} - {""})


def commit_urls(rec: dict) -> list[str]:
    return sorted({r.get("url", "") for r in rec.get("references", [])
                   if COMMIT_RE.match(r.get("url", ""))})


def eligible(rec: dict, seen: set[str]) -> str | None:
    """None if eligible, otherwise the first rule that excludes it."""
    rid = rec.get("id", "")
    if not GHSA_RE.fullmatch(rid):
        return "not_ghsa"
    if rec.get("withdrawn"):
        return "withdrawn"
    published = str(rec.get("published", ""))[:10]
    if not (PUBLISHED_FROM <= published <= PUBLISHED_TO):
        return "published_outside_window"
    if len(pypi_packages(rec)) != 1:
        return "not_exactly_one_pypi_package"
    if not has_fixed_event(rec):
        return "no_fixed_version"
    if not commit_urls(rec):
        return "no_github_commit_link"
    if rid in seen:
        return "already_seen"
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot", type=Path)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--exclude-file", type=Path, action="append", default=[])
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    seen = excluded_ids(args.repo, args.exclude_file)
    reasons: dict[str, int] = {}
    pool: dict[str, dict] = {}
    with zipfile.ZipFile(args.snapshot) as z:
        for name in sorted(z.namelist()):
            if not name.endswith(".json"):
                continue
            rec = json.loads(z.read(name))
            why = eligible(rec, seen)
            if why is not None:
                reasons[why] = reasons.get(why, 0) + 1
                continue
            pool[rec["id"]] = {
                "id": rec["id"],
                "package": pypi_packages(rec)[0],
                "published": str(rec.get("published", ""))[:10],
                "commit_urls": commit_urls(rec),
            }

    ids = sorted(pool)
    if len(ids) < N_PRIMARY + N_RESERVE:
        print(f"only {len(ids)} eligible advisories; need {N_PRIMARY + N_RESERVE}", file=sys.stderr)
        return 2
    picked = random.Random(SEED).sample(ids, N_PRIMARY + N_RESERVE)
    out = {
        "rule": "dataset/v0.1/SELECTION.md",
        "snapshot": {"file": args.snapshot.name, "sha256": sha256_file(args.snapshot)},
        "seed": SEED,
        "published_window": [PUBLISHED_FROM, PUBLISHED_TO],
        "excluded_seen_ids": len(seen),
        "excluded_by_rule": dict(sorted(reasons.items())),
        "eligible": len(ids),
        "primary": [pool[i] for i in picked[:N_PRIMARY]],
        "reserve": [pool[i] for i in picked[N_PRIMARY:]],
    }
    args.out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"eligible {len(ids)}; primary {N_PRIMARY}; reserve {N_RESERVE}; wrote {args.out}")
    for i, a in enumerate(out["primary"], 1):
        print(f"{i:2d}  {a['id']}  {a['package']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
