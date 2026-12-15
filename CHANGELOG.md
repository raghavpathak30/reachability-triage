# Changelog

Newest first. One entry per version tag. Dates are the dates of the git tags. "DECISIONS" names the sections of `DECISIONS.md` that were added in the tag's commit range. What shipped comes from the tag message and those sections.

The tags v0.1.0 to v0.3.5 are the web service (FastAPI, Postgres, an LLM triage agent and a web UI). The tags v0.4.0 to v0.7.0 add the app scan command line tool to a source tree that still holds that service. The service is not on `main` and is not supported. Its code is on the branch `archive/service` (tag `service-final`).

The version `0.8.0.dev0` was never released.

## v1.0.1

Date: the date of the git tag. DECISIONS: 45.

Fixes a bug in 1.0.0 that could make a finding `reachable` (exit 1) when its path starts only in a test.

- The bug (section 45). In 1.0.0 every start point in a test file was marked as app code, except `test_*` functions and fixtures. This covered routes, Celery tasks, CLI commands, `__main__` guards and console scripts. Also, `@patch` and `@mock.patch` from `unittest.mock` were read as HTTP routes. A path that started only in a test could therefore be `reachable` (`path_proven`) with exit 1, where `reachable_only_from_tests` and exit 0 is right. A route in `tests/integration/fakeapp.py` did the same when `tests/integration/__init__.py` exists and `tests/__init__.py` does not.
- The fix. Every start point in a test file is a test start point. A test file is a file named `test_*.py` or `*_test.py`, or a file under a directory named `tests` or `test`; other layouts, such as Django `tests.py` or a `testing/` directory, are still treated as app code. A test file is decided on the path relative to the indexed root, or to the app folder in a scan, never on the absolute path. Outside test files, `patch` imported from `unittest.mock` or `mock` is not a start point; `@app.patch` and `@router.patch` routes still are. A bare, uncalled `@mock.patch` outside a test file is still read as a route.
- README limits: "reachable" does not mean exploitable, what counts as a start point, and why the zero counts for paperless-ngx and netbox are weak evidence. The same note is in `agent_docs/DEMO.md`.
- Version 1.0.1 in `pyproject.toml`, `CITATION.cff` and the README citation. `demo.tape` and the recorded session in `agent_docs/DEMO.md` stay at 1.0.0.
- Results of the re-run on the four apps: see DECISIONS section 45, Results.

## v1.0.0

Date: the date of the git tag. DECISIONS: 38, 39, 40, 42, 43, 44.

A command line tool only. The service is gone from `main`.

- CLI-only `main` (section 39). The web service, the worker and the triage agent are removed. The engine eval runs without an agent. Three files of `src/reachability/triage/` stay because the scan imports them.
- Licence Apache-2.0, with `LICENSE` and `NOTICE`. `reachability --version`. A release workflow and a CI job that tests the built wheel (section 39).
- Robustness (section 42). Two files with one module name no longer stop a scan: one is indexed and the other is a gap. `match` cases and `except*` handlers are read. A package or app file that cannot be indexed becomes a gap, and the other packages are still checked. `--python X.Y` chooses the Python version for wheel tags and markers; without it the scan uses the highest version that the lockfile's constraint allows. When a scan ends in an error after the inventory was read, the summary of unpinned packages is written to stderr first.
- Determinism (section 43). Which call an `OPAQUE_CALL` finding cites no longer depends on the hash seed.
- A requirements line whose marker is nested too deeply now gets the note `marker is nested too deeply` on packaging 26.3 and 26.4 (section 44). On 26.4 the note had named the version.
- Dataset v0.1: 25 advisories with labelled functions, `labels.json`, `merge_labels.py`, a README and a CC-BY-4.0 licence (`dataset/v0.1`; sections 38 and 40 compare the scanner with it). The labels were drafted by Claude and checked by Raghav, who changed none. That does not show that the labels are right.
- Documentation for the command line tool: README, `agent_docs/DEMO.md`, `demo.tape`, this file and `CITATION.cff`.
- Metadata for PyPI: description, README, URLs, keywords and classifiers.

Open at this version: files that start with a byte order mark are not parsed (B6); some messages show internal placeholder ids and a failed fetch gets a wrong sentence (B5); the cap on target functions per advisory can cut functions that the fix changed; a wheel over 100 MB is not fetched. The README lists the limits.

## v0.7.0

2026-12-13. Tag message: "Installable CLI (S4a)". DECISIONS: 37.

The scanner is an installable command line tool, `reachability`, with three commands.

- `reachability scan <app dir>`, with `--snapshot`, `--snapshot-sha256`, `--format text|json`, `--cache-dir`, `--all`, `--fail-on`, `--verbose`, `--offline`, `--max-deps` and `--timeout`. Exit code 0, 1 or 2.
- `reachability db update` downloads the OSV PyPI snapshot into the cache.
- `reachability cache clear` deletes cached wheels and fix-commit diffs.
- Output is ordered by group, and text lists the first three groups in full.
- The wheel ships only the modules that the CLI imports. Its one runtime dependency is `packaging`.

## v0.6.0

2026-12-13. Tag message: "App scan eval corpus (S3)". DECISIONS: 32, 33, 34, 35, 36.

- Import closure, and the evidence levels `package_installed_not_imported`, `module_imported_by_app` and `no_target_symbol` (section 32).
- `DEPENDENCY_PIN_FIX`, and `possible_unseen_importers` on findings of the level "package installed, not imported" (section 34).
- An eval corpus for the scan with a miniature lane and a real-wheel lane, and `scripts/run_scan_eval.py` (section 35). Its first run failed one gate on row E6. The gate passes after a one-time change to that row's allowed answers, made after the run (section 36).
- A new snapshot, `osv-pypi-2026-12-12.zip` (section 33).

## v0.5.0

2026-12-12. Tag message: "App scan S1, S1.5, S1.6". DECISIONS: 28, 29, 30, 31.

Tagged 12 Dec 2026 on the 24 Nov merge commit, pushed 15 Dec 2026.

- `uv.lock` workspaces and `--member` (section 28).
- The decision that 1.0 is a command line package only (section 29).
- The scan pipeline: wheels are fetched from PyPI, one index is built from the app and the wheels, and findings carry a verdict. A finding is `reachable` only when the path ends at a `high` target; a confident path to a `medium` target is `unknown` with `PATH_TO_UNCONFIRMED_TARGET`. Link rules add scan-only edges, and the engine runs once per scan in a batch (section 30).
- `high` targets come from the advisory's own fix commit, fetched as a `.diff` from github.com. Class nodes are never targets (section 31).

## v0.4.0

2026-11-13. Tag message: "v0.4.0: app scan A1a, lockfile inventory and OSV matcher (CLI)". DECISIONS: 26, 27. Section 26 names an HTTP API for scans; that API was dropped in section 29 and did not ship.

- Reads a `requirements.txt`, `poetry.lock` or `uv.lock`, lists exact versions with a status, and matches the pinned ones against an OSV PyPI snapshot (section 27). It has no wheel fetch, call graph or verdict yet.

## v0.3.5

2026-11-11. Tag message: "Validate triage target fields on write; citation cleanup". DECISIONS: 25.

Service: the write side of the triage API validates the target fields.

## v0.3.4

2026-11-10. Tag message: "Engine UNKNOWN reasons get dedicated termination causes". DECISIONS: 24.

Service: each reason for an `unknown` engine verdict gets its own termination cause.

## v0.3.3

2026-11-09. Tag message: "Backlog sweep: NO_ENTRYPOINTS cause, 422 constant, real_llm deselected by default". DECISIONS: 23.

Service: a sweep of backlog items.

## v0.3.2

2026-11-08. Tag message: "Zero-entrypoint jobs return unknown; per-category redaction labels". DECISIONS: 22.

- A repository with no entrypoints gives `unknown`, not `not_reachable`. The engine still does this on `main`.
- Redactions in the service are labelled by category.

## v0.3.1

2026-11-07. Tag message: "job target in TriageOut (all fields nullable), repo_url credentials removed on read and rejected on write; JobPage no longer reads localStorage". DECISIONS: 21.

Service: the job's target is returned by the API, and credentials in a repository URL are removed on read and refused on write.

## v0.3.0

2026-10-20. Tag message: "v0.3.0: web UI (F1-F5)". DECISIONS: 18, 19, 20.

Service: a web UI with a submit form and a job page, served by a web container. It ran in stub mode (a deterministic policy, not a real model), local only, with no authentication. Real-model injection resistance was not claimed.

## v0.2.0

2026-10-03. Tag message: "Real-model reliability: tool_choice=required, prefix tolerance; 30/30 clean finishes". DECISIONS: 16, 17.

Service: changes to how the agent calls a real model.

## v0.1.0

2026-10-01. Tag message: "v0.1.0: Phase 7 ship — local docker compose stack (stub LLM default), compose smoke, README, demo. Real-model injection resistance unclaimed." DECISIONS: 1 to 15.

Service: the first release, a local stack that ran with a stub model by default.
