# Project: reachability-triage

## STABLE — do not edit mid-session (cache-critical)
Edits here do nothing until `/clear`, `/compact`, or restart.

- Stack as SHIPPED: a Python CLI. One runtime dependency, `packaging` (`pyproject.toml:11`).
- Package manager: pip + venv — always this, never switch. `requirements.txt` holds test dependencies only
- Test command: `pytest` (bare, full run)
- Lint/typecheck command: none configured
- Run command: `PYTHONPATH=src python -m reachability.cli scan <app dir>`
- Build command: `python -m build`; `bash scripts/check_wheel.sh` builds the committed tree and tests the installed wheel
- Do not touch: `.agent/`, `.venv/`, `__pycache__/`
- Success criteria for any change: `reachability --help` runs clean, no debug prints

## NOT BUILT — do not describe these as existing
v1.0.0 is not tagged. No release exists: nothing is on PyPI or TestPyPI, and the release workflow
(`.github/workflows/release.yml`) has never run. README, `agent_docs/DEMO.md` and CHANGELOG are not
updated for the CLI-only layout yet (S4b-2, after the dogfood): README and DEMO still describe the
archived service. No SARIF, no GitHub Action, no scan API or UI.
Also not built (app scan): per-dist cached indexes; a closure-first fetch order; a
dependency graph for requirements.txt or Poetry inputs; eviction for the CLI's wheel cache; the
advisory-to-symbol dataset; `Pipfile.lock`/`pylock.toml` inventory (1.0.1); live OSV queries (the
scan reads a local snapshot zip).
Items in DECISIONS.md can be intent only. Check the code before claiming any
of them work — in a README, docstring, commit message or comment.

Archived service (`DECISIONS.md` §39): the FastAPI app, Postgres worker, LangGraph/LLM triage agent,
web UI and Docker stack are not on `main`. They are on the local branch `archive/service` at `12c4427`
(v0.7.0). Most of `DECISIONS.md` §7-§25 and the `PHASE2`-`PHASE9`, `PHASE_LANGGRAPH` and `PHASE_FRONTEND`
documents in `agent_docs/` describe it and are history. Real-model injection resistance of that agent
is unclaimed (§13, §17). Three files of `src/reachability/triage/` stay because the scan imports them
and the wheel ships them: `__init__.py`, `index_adapter.py` (`build_repo_index`, imported at
`src/reachability/scan/combined.py:17`) and `sandbox.py` (`sandbox_untrusted_text`, imported at
`src/reachability/scan/targets.py:13`).

Release setup (S4b-1, `DECISIONS.md` §39) is built:
- Version `0.8.0.dev0` (`pyproject.toml:7`). `reachability --version` (`_VersionAction`,
  `src/reachability/cli.py:47`) reads the installed metadata; from a source tree it prints
  `reachability (source tree, not installed)`.
- Licence Apache-2.0: `LICENSE`, `NOTICE` (data credits), `pyproject.toml:9-10`. The sdist holds only
  `src/reachability`, `pyproject.toml`, the two licence files and `.gitignore`, never the test fixtures.
- `.github/workflows/release.yml`: tag `v*` publishes to PyPI (`:44`), a manual run to TestPyPI (`:58`),
  by trusted publishing. `scripts/check_release_tag.py` (run at `release.yml:20-22`) fails the build unless
  the tag is exactly `vX.Y.Z` and equals the `pyproject.toml` version.
- CI (`.github/workflows/tests.yml`): `test` (`:9`), `eval` (`:20`, engine eval), `scan-eval` (`:33`)
  and `wheel` (`:44`, `scripts/check_wheel.sh`: `tests/scan` on the installed wheel with the newest
  `packaging` its range allows).
- Known defect on packaging 26.4 and later: a requirements line with a marker nested more than 200
  levels is still `unsupported`, but its note blames the version (`src/reachability/scan/inventory.py:280-288`).
  Strict xfail in `tests/scan/test_s4a_markers.py`.

Engine eval (`scripts/run_engine_eval.py`): the 30 fixtures of `tests/fixtures/l5/` and
`tests/fixtures/l5_phase4/` through `build_repo_index` and `compute_reachability`, with gates G1, G2,
G3 and G5 of `agent_docs/PHASE4_EVAL_PROTOCOL.md` (G6 went with the agent). It also fails if any verdict
differs from `tests/fixtures/engine_eval_verdicts.json`, recorded from the old agent suite at `12c4427`.
`scripts/measure_l5.py` (`make measure-l5`) is the older 22-fixture measurement and is unchanged.

App scan (CLI), units S1, S1.5 and S1.6 (`DECISIONS.md` §26-§31, spec
`agent_docs/PHASE_APP_SCAN.md`), is built:
`reachability scan <app dir>` (`src/reachability/cli.py`; S4a below) reads the app's pinned `requirements.txt`, `uv.lock`
or `poetry.lock` (`src/reachability/scan/inventory.py`), matches it against the
snapshot (`src/reachability/scan/advisories.py`), fetches the installed and
first-fixed wheels from `pypi.org`/`files.pythonhosted.org` with sha256 checks
and caps (`src/reachability/scan/fetch.py`), builds one combined index of app
plus wheels with the unchanged `build_repo_index`
(`src/reachability/scan/combined.py`), adds scan-only `medium` link edges from
five rules — `constructor_init`, `reexport_alias`, `module_class_attr`,
`submodule_attr`, `module_singleton` (`src/reachability/scan/link.py`) — runs
one batch reachability pass per scan (`compute_reachability_batch`,
`src/reachability/index/reachability.py`), and writes JSON
(`schema_version "0"`) or text (`src/reachability/scan/render.py`). A target is
`high` only when the advisory names it in code form and the advisory's own fix
commit changes it (`src/reachability/scan/targets.py`,
`src/reachability/scan/fixcommit.py`); for that the scan fetches
`https://github.com/{owner}/{repo}/commit/{sha}.diff` for same-repo commit URLs
in the record (no API, no token; every failure is a `fix_commit_unavailable`
gap). Class nodes are never targets. Only a confident path to a `high` target is
`path_proven`; a confident path to a `medium` target is `unknown` /
`PATH_TO_UNCONFIRMED_TARGET`. Scans never say `not_reachable`: the engine's
`NOT_REACHABLE` maps to `unknown` / `NO_PATH_FOUND`
(`src/reachability/scan/query.py`). App and wheel source is parsed with `ast`,
never imported or run.

App scan unit S2a (`DECISIONS.md` §32) is built: every finding has one evidence
level, an `evidence` object and a registry `message`, and the text output ends
with `closure complete` or `closure incomplete: N gaps`
(`src/reachability/scan/render.py`; `import_closure_evaluated` is true). The app
import closure C(A) is `compute_closure` (`src/reachability/scan/closure.py:66`);
imports in `match` cases and `except*` handlers come from the index itself since S5. An indexed dist with no module in C(A) and no
inbound edge from C(A) is level 2 `package_installed_not_imported` /
`NOT_IMPORTED_BY_APP_CODE`, decided before any fix or query work
(`is_level2`, `pipeline.py:514`, applied at `pipeline.py:645`; the closure is computed at `pipeline.py:260`); levels 3 and 4 are assigned in `_leveled`
(`pipeline.py:386`); `closure_complete` counts only the gap kinds in
`CLOSURE_GAP_KINDS` (`models.py:19`). Level-2 evidence reads installed METADATA
and `entry_points.txt` (`distmeta.py:54`, wheel extraction rules version 2,
`fetch.py:30`). Messages come from `TEMPLATES` (`reasons.py:95`). The app input is
capped at 20,000 files, 200 MB of `.py` and depth 32 before any fetch
(`combined.py:35-44`, `pipeline.py:174`). Gate: miniature-lane rows E2, E4, E4w,
T1-T7, T9 (`tests/scan/test_s2a_rows.py`); the real-wheel lane and the open-webui
re-run are separate, and the level-2 reading can hide the would-be reason code.

App scan unit S2b (`DECISIONS.md` §34) is built: a finding with no targets whose fix
changed only `Requires-Dist` gets `DEPENDENCY_PIN_FIX` instead of `NO_CANDIDATE`
(`pipeline.py:632`, `requires_changed` in `src/reachability/scan/distmeta.py`), and every
level-2 finding carries `possible_unseen_importers` (`src/reachability/scan/unseen.py`):
dists the scan could not analyse that C(A) imports and that depend on the advisory's dist
in the uv.lock graph (`Inventory.dependency_graph`), each with its chain. It is `null` with
`dependency_graph: "unavailable"` when the input is not a uv.lock. An unfetched dist is
matched by import name = dist name only, so `pillow`/`PIL` is missed and an empty list
does not prove there is no unseen importer. No open-webui finding has
`DEPENDENCY_PIN_FIX`; only tests exercise it.

App scan unit S4a (`DECISIONS.md` §37) is built: the scanner is an installable CLI.
`pyproject.toml:5-14` names the distribution `reachability-triage` (not
published), its one runtime dependency `packaging`, and the console script
`reachability` -> `reachability.cli:main`. The wheel ships only the import closure of
`reachability.cli`; `tests/scan/test_s4a_packaging.py` recomputes it. The module form
`PYTHONPATH=src python -m reachability.cli` still works. Commands (`build_parser`,
`src/reachability/cli.py:67`; flags cannot be abbreviated):
- `reachability db update` (`update_snapshot`, `src/reachability/osvdb.py:96`) downloads the
  OSV PyPI zip from one host and saves `osv-pypi-YYYY-MM-DD.zip` plus a `.sha256` sidecar in
  the cache dir. It never runs during `scan`. The sidecar detects local corruption, not a bad
  upstream.
- `reachability scan <app dir>` uses the newest cached snapshot when `--snapshot` is omitted;
  with `--snapshot` it needs `--snapshot-sha256` or a sidecar (`select_snapshot`,
  `src/reachability/snapshot_select.py:36`). There is no default hash and no fallback to an
  older snapshot.
- `reachability cache clear` (`clear_cache`, `src/reachability/cacheclear.py:81`) deletes
  cached wheels and fix-commit diffs, never snapshots, and refuses while a scan holds the cache
  lock (`src/reachability/cachelock.py:29,53`) or where `fcntl` is missing.
`--cache-dir` is one directory for all three; the default is the user cache dir
(`src/reachability/cachedir.py:7`), and wheels persist there. `--wheel-dir` without
`--cache-dir` keeps wheels in a scratch dir (`cli.py:194`).
Exit codes (`_exit_code`, `cli.py:118`): 0 nothing matched, 1 something matched `--fail-on`
(`reachable` by default, `reachable-or-tests`, `never`) or any `malicious` entry exists
unless `never`, 2 error. A budget cut or a gap alone never causes 1 or 2.
Output order is fixed at render time (`group_of` and `ranked`, `src/reachability/scan/rank.py:7,42`,
applied at `src/reachability/scan/render.py:44`): reachable, only from tests,
`PATH_TO_UNCONFIRMED_TARGET`, other `module_imported_by_app`, `no_target_symbol`,
`package_installed_not_imported`. `run_scan`'s own order is unchanged. Text lists the first
three groups in full and one summary line for each of the others (`render_text`,
`render.py:79`); `--all` lists every finding; JSON always has all of them.
Other flags: `--offline` uses only the cache: a missing or ambiguous wheel is a
`not_fetched_offline` gap (`src/reachability/scan/fetch.py:308,387`) and its finding is
`NO_CANDIDATE` (`pipeline.py:542,591`); `--max-deps` (default 150, counts first-fixed wheels
and cache hits); `--timeout` (default 600 s, analysis only, not downloads); `--verbose`
(stderr only). JSON `stats` records `offline`, `max_deps` and `timeout_seconds`
(`pipeline.py:337-339`). Results can differ between Python versions, because source is parsed
with the running interpreter's `ast`.

App scan unit S5 (`DECISIONS.md` §42; there is no §41) is built:
- Two files with one module name never raise: a package's `__init__.py` wins over the `.py` file and the loser is
  a `shadowed_module` gap; any other duplicate is a `collision` gap (`drop_shadowed`,
  `src/reachability/index/discovery.py:46`; `_select_files`, `src/reachability/scan/combined.py:208`).
- The symbol and import tables enter `match` cases and `except*` handlers (`src/reachability/index/symbols.py:74,87`,
  `src/reachability/index/imports.py:70,83`).
- A dist or app file that cannot be indexed is an `index_error` gap and the rest is still indexed (`_isolate`,
  `combined.py:341`). Findings of such a dist are `NO_CANDIDATE` with their own message (`pipeline.py:548`). Text prints
  "N of M packages could not be analysed" (`render.py:138`).
- `--python X.Y` (3.9-3.14) sets the version for wheel tags and markers. The default is the highest version the
  app's own constraint allows (`_find_target`, `src/reachability/scan/inventory.py:930`; `target_from_constraint`,
  `src/reachability/scan/target.py:97`), else 3.13. It is recorded in `stats` and in the text header.
- When a scan ends in exit 2 after the inventory was matched, the unpinned summary goes to stderr before the error.
The re-run on the five dogfood apps is in §42 Results. Only open-webui has `path_proven` findings, the same two as
in §38. An `OPAQUE_CALL` finding cites the first reached opaque call by (file, line, column, callee name), so the
JSON does not depend on the hash seed (`_opaque_path`, `src/reachability/index/reachability.py:165`, `DECISIONS.md` §43).
Open (B6, a 1.0.1 item that the README must list under limits): a file starting with a UTF-8 byte order mark is not
parsed; it is an `unparsed_file` gap.

App scan unit S3 (`DECISIONS.md` §35) is built: the §4 eval corpus (21 rows,
`tests/fixtures/app_scan/eval/`), `scripts/run_scan_eval.py --lane=miniature|real` applying
G1-G8, and the CI job `scan-eval` (`.github/workflows/tests.yml:33`, miniature lane, network
blocked and counted). The real-wheel lane is run locally only: it downloads the wheels pinned in
`eval/real_wheels.json`. The first run **failed** G2 on E6 on
both lanes; every hard gate passes only after a one-time label exception for E6 that Raghav
approved after that run (`DECISIONS.md` §36), so never describe the corpus as passing as
pre-registered. Of the five G3 rows only E1b is
`path_proven`; E1r, E3r, E5 and T8 pass as `unknown`, so do not describe the corpus as showing
that the scan finds those paths. Stand-ins are cut from the real wheels by
`scripts/build_scan_standins.py`; `tests/scan/test_s3_lane_parity.py` holds the miniature lane to
the recorded real-lane outcome. §4 is frozen.

AST index (`agent_docs/PHASE1_AST_INDEX.md`): L1 (module discovery + import
map), L2 (symbol table — functions, classes, methods, nested functions,
module-level callable aliases, decorator/base resolution), L3 (call
edge extraction — every `ast.Call` resolved to a `CallEdge` with
`caller_id`/`callee_id`/`confidence`/`resolution_rule`, per the table in
section 3), and L4 (entrypoint detection — `if __name__ == "__main__"`,
`[project.scripts]`, route/celery/CLI decorators, `test_*`/pytest-fixture
functions — plus BFS-based reachability verdicts and the
`search_symbol`/`find_callers`/`resolve_import` query layer), and L5
(a 22-fixture adversarial measurement corpus + `scripts/measure_l5.py`,
see DECISIONS.md §4) are built, all in `src/reachability/index/` (L5's
corpus lives in `tests/fixtures/l5/`). Not built: `.reachability/index.json`
serialization.
`compute_reachability` returns one of four verdicts —
`reachable`/`reachable_only_from_tests`/`not_reachable`/`unknown` — each
with a `path: list[CallEdge] | None` or a `reason: str`, never a bare
true/false.

L3-specific gaps, not deferred to a named unit, documented in
`.agent/plan.md`'s Out of scope section: calls inside a `lambda` body, a
call sitting directly in a class body outside any method, and
`cls.method()`/`super().method()` (treated as unresolved, not MRO) are
never extracted as edges; `self.method()` MRO resolution is
declaration-order DFS over bases, not true C3 linearization.

L4-specific gaps, documented in `.agent/plan.md`'s Out of scope section:
Django URLconf and argparse `set_defaults(func=...)` dispatch-target
detection are not implemented (spec names both; deliberate deviation, not
an oversight — see plan for rationale); `setup.py`/`[tool.poetry.scripts]`
console-script parsing is not implemented (only PEP 621
`[project.scripts]`/`[project.gui-scripts]` via stdlib `tomllib`).

Zero entrypoints (v0.3.2, `DECISIONS.md` §22): `compute_reachability` with an
empty entrypoint list returns `unknown` with the reason "no entrypoints detected;
reachability cannot be determined without an entrypoint"
(`src/reachability/index/reachability.py:188-195`), not `not_reachable`; the
early return still precedes the D1/D3 checks. A library wheel such as `six` gets
this verdict in package mode. The four `UNKNOWN` reasons are constants at
`src/reachability/index/reachability.py:9-17`.

The sandbox labels what it redacts (`src/reachability/triage/sandbox.py:58-61`):
`[REDACTED: instruction-like text]`, `[REDACTED: absolute path]`, `[REDACTED: token]` (also
registered secrets) and `[REDACTED: system-prompt-like text]`.

A *named* unresolved call (e.g. `obj.load()`) bridges to `unknown` for
**any** query whose `target_symbol` matches that name, regardless of
`target_module` — a known false-positive-toward-`unknown` gap, since an
unresolved callee carries no module information to check. This is an
accepted consequence of resolving toward `unknown` over a wrong confident
answer, not something L4 attempts to fix (would require L3 to record
receiver-module provenance). L3 is frozen against new resolution
capability, not against fixes that reduce confidence.

L5 (DECISIONS.md §4) found and fixed the more severe, nameless version of
this same class of gap: `getattr(obj, name)()` with no literal name, or
`eval`/`exec` of a string, previously fell through to a confident
`NOT_REACHABLE` — the worst class of bug this project defines.
`compute_reachability` now degrades to `unknown` whenever such a call is
reachable anywhere in the repo (D1), and does the same for any symbol
referenced by name outside a call position anywhere in the repo — e.g. a
function passed by reference to a framework callback or
`monkeypatch.setattr` (D3). Both checks are corpus-wide, not scoped to the
query target — see DECISIONS.md §4 for why that's an accepted trade-off.
A code-review-found gap once raised here — an intermediate attribute-chain
segment of an unrelated call (e.g. the `probe` in `toolbox.probe.execute()`)
leaking into D3's escape set — is closed: DECISIONS.md §5.3's narrowing of
`_LoadOutsideCallCollector` already excludes any Name/Attribute that is not
itself a value-bound expression at an assignment or call-argument position,
which excludes exactly this shape; Phase 4's fixture 21
(`agent_docs/PHASE4_EVAL_HARNESS.md`,
`tests/fixtures/l5_phase4/21_attribute_chain_segment_escape/`) empirically
confirms this AST shape now resolves `not_reachable`, not `unknown`.

## Handoff protocol
- Agents communicate through files in `.agent/`. Read the previous phase's
  file before doing anything.
- Never invent a plan. Read `.agent/plan.md`.
- Agents do not message each other. The main thread carries every handoff.

## Conventions
- Reachability verdicts must carry their evidence — the call path, or the
  reason none was found. A bare true/false is not an acceptable output.
- New dependencies go in the plan first, then `pyproject.toml` (runtime) or
  `requirements.txt` (tests, pinned). A test holds the runtime list to the import closure
  (`tests/scan/test_s4a_packaging.py`).

## POINTERS — read on demand, do not inline
- Decisions and rationale: `DECISIONS.md`
- Diagrams: `agent_docs/`

