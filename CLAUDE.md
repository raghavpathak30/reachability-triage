# Project: reachability-triage

## STABLE — do not edit mid-session (cache-critical)
Edits here do nothing until `/clear`, `/compact`, or restart.

- Stack as SHIPPED: Python, FastAPI, uvicorn, pydantic. Single `main.py`. Web UI in `web/`: React 19, TypeScript, Vite, react-router, npm, served by nginx.
- Package manager: pip + venv (`requirements.txt`) — always this, never switch
- Test command: `pytest` (bare, full run)
- Lint/typecheck command: none configured for Python; `web/` has `npm run typecheck` and `npm run lint` (`web/package.json:12-13`)
- Run command: `uvicorn main:app --reload`
- Build command: `docker compose build`
- Do not touch: `.agent/`, `.venv/`, `__pycache__/`
- Success criteria for any change: the app starts clean, no debug prints

## NOT BUILT — do not describe these as existing
A distributed task broker/queue, capped retries-with-backoff **at
the job-lifecycle level** (a failed/errored triage job is not automatically
re-run — Phase 5 U2's retry-with-backoff is scoped to a single
`GroqLLMClient` API call, not the job as a whole, see the Phase 5
paragraph below), per-user quotas, cost accounting **as a system**
(budgets, alerts, cross-job aggregation — Phase 5 persists a per-job
token/cost/model/prompt-version record, which is a narrower thing, see
below), DB-stored prompt versioning, CI-gated prompt changes, a deterministic
guard against repeating an identical tool call (`run_trace.py:108` only *measures*
`repeated_calls` after the fact), a re-prompt on a text reply, and assistant turns
in the model's context (`langgraph_loop.py:210` appends only tool results). The
last three are Phase 9 findings, see `DECISIONS.md` §17.
Also not built (web UI): a server-side job list (recent jobs live in browser
localStorage, max 20), auth on the web UI, `repo_url` acquisition,
client-side target-format validation (the form only checks non-empty,
`web/src/lib/formErrors.ts:31`; the dotted-identifier rule is enforced by
`POST /v1/triage` only, `DECISIONS.md` §25), and
the demo GIF (`agent_docs/screenshots/demo.gif` does not exist).
Frontend (`web/`, `agent_docs/PHASE_FRONTEND.md`): F1 (scaffold, typed
client), F2 (`/` submit form, `usePollTriage`, recent-jobs panel) and F3
(`/jobs/:id` job view: `web/src/routes/JobPage.tsx:94` wires `usePollTriage`;
verdict/path/commentary/trace/failed/404/capped states, R9 trim only on
`CallEdge.file` and `reason`) and F4 (frontend container: `web/Dockerfile:3,10`
pinned bases, `web/nginx.conf` + `web/nginx/security-headers.conf:1-3` CSP/nosniff/
no-referrer headers, `web` service at `docker-compose.yml:60`, CI `web` job at
`.github/workflows/tests.yml:116`, smoke checks (h)-(k) in `scripts/smoke_compose.sh`;
local only, no TLS or auth; plan `agent_docs/plans/F4_PLAN.md`) are merged. F5 is docs only (README "Web UI"
section, DEMO.md browser walkthrough, `DECISIONS.md` §20; plan
`agent_docs/plans/F5_PLAN.md`). The footer shows no version. What the web UI does
not do is listed in the web UI bullet of NOT BUILT above. The web container
resolves `api` once at nginx startup, so restart `web` after recreating `api`. The CI
`web` job has run and passed on GitHub.
Also not built (app scan): per-dist cached indexes; a closure-first fetch order; a
dependency graph for requirements.txt or Poetry inputs; the rest of S4 (S4b: no PyPI
release or release workflow, no licence file, no SARIF, README and DEMO.md do not
describe the CLI contract yet; the FastAPI/Postgres/LangGraph/web service is not
archived); eviction for the CLI's wheel cache; the advisory-to-symbol
dataset; `Pipfile.lock`/`pylock.toml` inventory (1.0.1); live OSV queries (the
scan reads a local snapshot zip); any scan API, table
or UI (`/v1/scans` does not exist).
These are in DECISIONS.md as intent. Check the code before claiming any
of them work — in a README, docstring, commit message or comment.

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
import closure C(A) is `compute_closure` (`src/reachability/scan/closure.py:120`);
imports in `match` cases and `except*` handlers, which L1 does not walk, are added
by `_extra_imports` (`closure.py:74`). An indexed dist with no module in C(A) and no
inbound edge from C(A) is level 2 `package_installed_not_imported` /
`NOT_IMPORTED_BY_APP_CODE`, decided before any fix or query work
(`is_level2`, `pipeline.py:488`, applied at `pipeline.py:617`; the closure is computed at `pipeline.py:245`); levels 3 and 4 are assigned in `_leveled`
(`pipeline.py:365`); `closure_complete` counts only the gap kinds in
`CLOSURE_GAP_KINDS` (`models.py:19`). Level-2 evidence reads installed METADATA
and `entry_points.txt` (`distmeta.py:52`, wheel extraction rules version 2,
`fetch.py:29`). Messages come from `TEMPLATES` (`reasons.py:95`). The app input is
capped at 20,000 files, 200 MB of `.py` and depth 32 before any fetch
(`combined.py:32-41`, `pipeline.py:166`). Gate: miniature-lane rows E2, E4, E4w,
T1-T7, T9 (`tests/scan/test_s2a_rows.py`); the real-wheel lane and the open-webui
re-run are separate, and the level-2 reading can hide the would-be reason code.

App scan unit S2b (`DECISIONS.md` §34) is built: a finding with no targets whose fix
changed only `Requires-Dist` gets `DEPENDENCY_PIN_FIX` instead of `NO_CANDIDATE`
(`pipeline.py:604`, `requires_changed` in `src/reachability/scan/distmeta.py`), and every
level-2 finding carries `possible_unseen_importers` (`src/reachability/scan/unseen.py`):
dists the scan could not analyse that C(A) imports and that depend on the advisory's dist
in the uv.lock graph (`Inventory.dependency_graph`), each with its chain. It is `null` with
`dependency_graph: "unavailable"` when the input is not a uv.lock. An unfetched dist is
matched by import name = dist name only, so `pillow`/`PIL` is missed and an empty list
does not prove there is no unseen importer. No open-webui finding has
`DEPENDENCY_PIN_FIX`; only tests exercise it.

App scan unit S4a (`DECISIONS.md` §37) is built: the scanner is an installable CLI.
`pyproject.toml:6-12` names the distribution `reachability-triage` (0.7.0.dev0, not
published), its one runtime dependency `packaging`, and the console script
`reachability` -> `reachability.cli:main`. The wheel ships only the import closure of
`reachability.cli`; `tests/scan/test_s4a_packaging.py` recomputes it. The module form
`PYTHONPATH=src python -m reachability.cli` still works. Commands (`build_parser`,
`src/reachability/cli.py:39`; flags cannot be abbreviated):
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
`--cache-dir` keeps wheels in a scratch dir (`cli.py:157`).
Exit codes (`_exit_code`, `cli.py:81`): 0 nothing matched, 1 something matched `--fail-on`
(`reachable` by default, `reachable-or-tests`, `never`) or any `malicious` entry exists
unless `never`, 2 error. A budget cut or a gap alone never causes 1 or 2.
Output order is fixed at render time (`group_of` and `ranked`, `src/reachability/scan/rank.py:7,42`,
applied at `src/reachability/scan/render.py:44`): reachable, only from tests,
`PATH_TO_UNCONFIRMED_TARGET`, other `module_imported_by_app`, `no_target_symbol`,
`package_installed_not_imported`. `run_scan`'s own order is unchanged. Text lists the first
three groups in full and one summary line for each of the others (`render_text`,
`render.py:79`); `--all` lists every finding; JSON always has all of them.
Other flags: `--offline` uses only the cache: a missing or ambiguous wheel is a
`not_fetched_offline` gap (`src/reachability/scan/fetch.py:354,361`) and its finding is
`NO_CANDIDATE` (`pipeline.py:515,562`); `--max-deps` (default 150, counts first-fixed wheels
and cache hits); `--timeout` (default 600 s, analysis only, not downloads); `--verbose`
(stderr only). JSON `stats` records `offline`, `max_deps` and `timeout_seconds`
(`pipeline.py:318-320`). Results can differ between Python versions, because source is parsed
with the running interpreter's `ast`.

App scan unit S3 (`DECISIONS.md` §35) is built: the §4 eval corpus (21 rows,
`tests/fixtures/app_scan/eval/`), `scripts/run_scan_eval.py --lane=miniature|real` applying
G1-G8, and the CI job `scan-eval` (`.github/workflows/tests.yml:66`, miniature lane, network
blocked and counted). The real-wheel lane is run locally only: it downloads the wheels pinned in
`eval/real_wheels.json`. The first run **failed** G2 on E6 on
both lanes; every hard gate passes only after a one-time label exception for E6 that Raghav
approved after that run (`DECISIONS.md` §36), so never describe the corpus as passing as
pre-registered. Of the five G3 rows only E1b is
`path_proven`; E1r, E3r, E5 and T8 pass as `unknown`, so do not describe the corpus as showing
that the scan finds those paths. Stand-ins are cut from the real wheels by
`scripts/build_scan_standins.py`; `tests/scan/test_s3_lane_parity.py` holds the miniature lane to
the recorded real-lane outcome. §4 is frozen.

Live LLM API integration and content-hash caching, previously listed
here, are now built — see the Phase 5 paragraph below and
`DECISIONS.md` §12.

Phase 2 U3/U4 (originally `src/reachability/triage/agent_loop.py`,
`src/reachability/triage/sandbox.py`, `src/reachability/triage/stub_llm.py`)
built a stub-LLM tool-calling loop over `search_symbol`/`find_callers`/
`resolve_import`, a hard tool-call budget, and a `sandbox_untrusted_text`
injection-resistance boundary live from its first commit. **Superseded by
Phase LangGraph's Unit 6 cutover** (see the Phase LangGraph paragraph
below): the hand-rolled loop module itself is deleted, and its
tool-schema/dispatch/target-matching logic now lives in
`src/reachability/triage/tool_dispatch.py`, imported by
`src/reachability/triage/langgraph_loop.py`. The guarantees these two
units established are still true today, just implemented differently: the
hard tool-call budget and the `sandbox_untrusted_text` injection-resistance
boundary both still hold. The LLM in that loop
is a deterministic stub (`stub_llm.py`), never a live API call — do not
describe this as a working agent against a real model.

Phase 2 U5 (`src/reachability/triage/job_runner.py`) is built: `POST
/v1/triage` dispatches `run_triage_job` via FastAPI's `BackgroundTasks`,
chaining `acquire_source` → `build_repo_index` → `run_triage_loop_langgraph` and
mutating `TRIAGE_DB[triage_id]` through `QUEUED → RUNNING →
COMPLETED/FAILED`; `GET /v1/triage/{triage_id}` returns the widened record
including `finding`/`error`. This is real, working end-to-end HTTP wiring —
not a stub — but it is explicitly an **in-process** runner
(`asyncio`/`BackgroundTasks`), never a distributed broker/queue, and
`TRIAGE_DB` is still an in-memory dict with no persistence across a process
restart.

Phase 2 U6 (`src/reachability/agent/eval_harness.py`) is built: `run_eval_suite()`
runs the full triage agent loop (`run_triage_loop_langgraph`, not a direct
`compute_reachability` call) over 30 fixtures across two directories — the
original 22 in `tests/fixtures/l5/` (reused) plus 8 new fixtures added by Phase 4
in `tests/fixtures/l5_phase4/` — gated by six pre-registered gates
(`agent_docs/PHASE4_EVAL_PROTOCOL.md`, which supersedes
`agent_docs/U6_EVAL_PROTOCOL.md`'s historical 22-fixture numbers): G1/G2/G3/G5/G6
hard (G2's floor is now 6 of 7, up from U6's original 4 of 5), G4 reported-only.
`src/reachability/agent/prompt_registry.py` + `prompts/v1/*.md` are file-based
prompt-versioning scaffolding (`PROMPT_VERSION = "v1"`, `load_prompt()`) — genuinely
inert today, not read by `stub_llm.py` or `langgraph_loop.py` (a static test in
`tests/test_eval_harness.py` guards this), since the agent loop is still a
deterministic stub with no prompt-reading code path. Do not describe the eval
harness as CI-gating prompt changes against a real model — it gates a stub loop's
verdicts against fixture labels, file-based, not a live model.

Phase 4 (`agent_docs/PHASE4_EVAL_HARNESS.md`, `agent_docs/PHASE4_EVAL_PROTOCOL.md`)
is built: the eval corpus grew from 22 to 30 fixtures (8 new adversarial fixtures,
`21`-`28`, in a new sibling directory `tests/fixtures/l5_phase4/`, each probing a
D1/D3 trade-off or a `DECISIONS.md` §5.3 AST-shape gap that no existing L5
fixture exercised), and `run_eval_suite()` (`scripts/run_eval_suite.py`) is now
wired into CI as a new, required `eval` job in
`.github/workflows/tests.yml`, parallel to `test`/`concurrency`, with no
`services: postgres:` block since the eval harness never touches
`DATABASE_URL`. `tests/fixtures/l5/`, `scripts/measure_l5.py`, and
`agent_docs/L5_PROTOCOL.md` are untouched by this phase — the sibling-directory
design keeps `measure_l5.py`'s own dynamically-computed G2 pool mechanically
unaffected. Whether the `eval` job actually blocks a merge depends on this
repo's branch-protection required-status-checks list, a server-side GitHub
setting this file does not control.

Phase LangGraph (`src/reachability/triage/langgraph_loop.py`) is built: as
of this phase's Unit 6 cutover, the triage loop runs on a LangGraph
`StateGraph`, not the hand-rolled Python loop Phase 2 U3/U4 originally
shipped. This is an explicit, goal-driven architecture change, not a bug
fix or a gap closure — `.agent/investigation.md`'s original analysis
recommended **deferring** a LangGraph migration, and that recommendation
was knowingly overridden; see `agent_docs/PHASE_LANGGRAPH.md` §0 for the
full rationale for why. `src/reachability/triage/tool_dispatch.py` now
holds the shared tool-schema/dispatch/target-matching surface (`TOOL_SCHEMAS`,
`AgentLoopError`, `_is_well_formed_tool_call`, `_dispatch_tool`,
`_confirmed_id_matches_target`) both the old and new loops used; the old
loop module itself is gone, not deprecated. There is no backend-selection
flag left — `job_runner.py`, `eval_harness.py`, and `src/reachability/agent/__init__.py`
all call `run_triage_loop_langgraph` unconditionally. Unit 5's parallel-run
parity harness proved the two loops agreed byte-for-byte on verdict/path/
reason across all 30 eval fixtures before the old loop was deleted, and
this cutover's own post-deletion `scripts/run_eval_suite.py` re-run
confirmed the same 30/30 result against the sole remaining implementation.

Phase 3 (`src/reachability/db/` — `models.py`'s `TriageJob`/`Base`,
`session.py`'s lazily-configured `DATABASE_URL`-backed engine/sessionmaker,
`repository.py`'s `create_job`/`get_job`; `src/reachability/triage/worker.py`;
`src/reachability/triage/reaper.py`) is built: `main.py`'s in-memory
`TRIAGE_DB` dict and `BackgroundTasks` dispatch are gone entirely, replaced
by a Postgres-backed `triage_jobs` table (Alembic-migrated from its first
commit) and an independent polling worker (`python -m
reachability.triage.worker`) owning three explicit, independently-committing
transaction boundaries: claim (`SELECT ... FOR UPDATE SKIP LOCKED`,
demonstrated safe under real concurrent load by a dedicated stress test —
8 threads against 20 rows, 5 iterations), execute (`run_triage_job`, no
lock held), and finalize (guarded by a `worker_id`/`attempt_count` check so
a late, reaped-but-not-actually-dead worker's result can never clobber a
reclaiming worker's). A stale-job reaper (`reap_stale_jobs`) resets a
`running` job whose `updated_at` is older than
`TRIAGE_STALE_JOB_TIMEOUT_SECONDS` (default 300s) back to `queued`,
superseding DECISIONS.md §1's earlier "deferred to Phase 4" note for
dead-worker recovery — see DECISIONS.md §8. **Three accepted limitations,
stated plainly, not silently absorbed:** (1) no mid-execution heartbeat —
`updated_at` only moves at claim and finalize, so a single real job
legitimately running longer than the timeout gets reaped and reclaimed
while still alive (bounded duplicate work, not corruption, since the
finalize guard prevents a stale result from ever being applied); (2) this
design does not recover a genuinely *hung* (not crashed) worker when
exactly one worker process is running — recovery needs either a process
supervisor restarting a crash, or a second, independently-running worker
process; (3) an orphaned `tempfile.TemporaryDirectory` on a hard
SIGKILL/OOM crash is not cleaned up, a pre-existing possibility made
mechanically more frequent by this phase's designed crash-and-reclaim path.
A fourth risk — a malformed stored `target` or other failure outside
`run_triage_job`'s own guard crashing the whole worker process (review
finding, `.agent/review.md`) — is guarded, not merely documented:
`run_worker_once` finalizes such a job as `failed` instead of leaving it
`running`, and `main()`'s loop itself never dies from a residual exception
(e.g. inside `finalize_job` or `reap_stale_jobs`) — it logs and keeps
polling. The one narrow remaining gap: a failure raised by `finalize_job`
itself (rather than by building the request or running the job) is not
retried as a second finalize call, since that could fail for the same
reason — that row is left `running` for the reaper's timeout to recover,
same as any other crash-during-execute case.

Phase 5 (`src/reachability/triage/groq_llm.py`, `llm_errors.py`,
`llm_config.py`, `llm_cache.py`) is built: `job_runner.py` now
constructs a real `GroqLLMClient` (Groq, model pinned in `llm_config.py`)
whenever `TRIAGE_LLM_MODE` is unset or `groq` (Phase 7 made this
mode-selected, no longer unconditional — see the Phase 7 paragraph below;
`job_runner.py:110-130`) — this is a **second
implementation of the unchanged `StubLLMClient` Protocol**
(`stub_llm.py:95-98`, byte-for-byte untouched), not a widened interface.
`DeterministicPolicyStubLLMClient` still exists and still drives the
CI-blocking eval gate's stub lane; with `TRIAGE_LLM_MODE` unset,
production jobs do not construct it (with `stub`, they do). A typed error taxonomy (`llm_errors.py`: timeout,
rate-limited, transport, refusal, truncated, malformed-response) degrades
every failure class to `Verdict.UNKNOWN` with a preserved reason string,
never a wrong confident verdict — timeout/rate-limited/transport retry up
to 3 times with backoff at the single-API-call level only (not the job
level, see NOT BUILT above); refusal/malformed/truncated never retry.
`triage_jobs` gained `token_count`/`total_cost`/`model_string`/
`prompt_version` columns and a new, Postgres-backed
`llm_response_cache` table (content-hash-keyed on prompt version + model +
the literal system-prompt/tool-schema text + conversation context — this
last part was a post-review fix, see DECISIONS.md §12(e); the original
key omitted the literal prompt text and could have gone stale across a
future in-code prompt edit without bumping `PROMPT_VERSION`), bypassable
via `TRIAGE_LLM_CACHE_DISABLED`. The production client swap
(`job_runner.py`) was made citing a real-model injection-resistance gate
(`agent_docs/PHASE5_INJECTION_REAL_MODEL.md`) that was **not met**: zero
observed injection wins, but no real-model adversarial run ever completed
an investigation (Phase 8: 0 of 3; Phase 9, `DECISIONS.md` §17 and
`agent_docs/PHASE9_RESULTS.md`: 1 of 9 adversarial runs finished, with no
manipulation, 6 ended in `budget_exceeded`, 2 were infrastructure errors; a
benign-filler control looped to the budget in 7 of 7 valid runs with identical
metrics, so the looping is not attributable to the injected payload). The clean
30-fixture baseline went from 16 finished and 14 `llm_malformed_response` in
Phase 8 to 30 of 30 finished in Phase 9: `GroqLLMClient` now accepts the exact
`functions.` tool-name prefix (`groq_llm.py:88,518-519,560-568`) and defaults to
`tool_choice="required"` (`groq_llm.py:312`). Budget exhaustion is not
counted as resistance (§13). **Real-model injection resistance is
unclaimed.** A new, non-blocking
`eval-real` CI job (`.github/workflows/tests.yml`) runs the same
30-fixture eval corpus against the real client — `workflow_dispatch`-only,
never on push/PR, behind a required-reviewers GitHub Environment not yet
created as of this merge (repo-admin action needed, along with adding the
`GROQ_API_KEY` secret) — with only G1 (zero false `not_reachable`) hard;
the existing, unchanged `eval` job remains the sole CI-blocking gate. See
DECISIONS.md §12 for the full unit-by-unit rationale and what this phase
does and does not close.

Phase 7 (`Dockerfile`, `docker-compose.yml`, `docker-compose.smoke.yml`,
`scripts/smoke_compose.sh`, `scripts/demo.sh`, `agent_docs/DEMO.md`) is
built: a local Docker Compose stack (`db`, one-shot `migrate`, `api`,
`worker`) that runs with no Groq key, because compose sets
`TRIAGE_LLM_MODE=stub` (`DeterministicPolicyStubLLMClient`, a deterministic
policy, **not a real model**). The code default when the variable is unset
is still `GroqLLMClient`; any other value fails the job, and the worker at
startup (`job_runner.py:110`, `worker.py:246`). The static index and
call-graph analysis are real in both modes. `triage_jobs.llm_mode`
(migration 0004) records which mode produced each verdict and
`GET /v1/triage/{id}` returns it. `scripts/smoke_compose.sh` (CI job
`compose-smoke`) runs three offline fixture wheels (02/09/13) through the
stack and checks verdicts against `label.json` allowed sets. This is local
only: no auth, no deployment. Still NOT BUILT: job-level retries, quotas,
cost accounting as a system, a worker heartbeat (the worker healthcheck
proves database connectivity only). See `DECISIONS.md` §15.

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
(`src/reachability/index/reachability.py:124-131`), not `not_reachable`; the
early return still precedes the D1/D3 checks. A library wheel such as `six` gets
this verdict in package mode. In real-lane reports this reason classifies as
`NO_ENTRYPOINTS` (`termination_cause.py:150-151`, matched on
`NO_ENTRYPOINTS_REASON`, `reachability.py:9`); the other three `compute_reachability`
`UNKNOWN` reasons classify as `LOW_CONFIDENCE_PATH`, `OPAQUE_CALL` and
`NAME_ESCAPE` (`termination_cause.py:153-158`, matched on the constants at
`reachability.py:10-16`), so no engine-produced reason is `UNCLASSIFIED`, see
`DECISIONS.md` §24. The sandbox now labels what it redacted (`sandbox.py:72-75`,
`sandbox.py:183-188`): `[REDACTED: instruction-like text]` (categories 1 and 2),
`[REDACTED: absolute path]`, `[REDACTED: token]` (also registered secrets) and
`[REDACTED: system-prompt-like text]`. The web UI mutes every
`[REDACTED: <label>]` form (`web/src/lib/displayText.ts:24-37`) with a
per-label tooltip; jobs stored before v0.3.2 carry the old marker for every
category. `PROMPT_VERSION` was not bumped (§22).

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
- New dependencies go in the plan first, then `requirements.txt`. Pin them.

## POINTERS — read on demand, do not inline
- Decisions and rationale: `DECISIONS.md`
- Diagrams: `agent_docs/`

