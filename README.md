# reachability-triage

`reachability` is a command-line tool for Python apps. It reads the app's pinned dependencies and matches them against a local snapshot of OSV advisories. For each advisory it fetches the installed wheel and the first fixed wheel, finds candidate functions (those that differ between the two releases, and those the advisory names), and builds one index of the app plus those wheels. Then it checks whether the app's code has a call path to one of those functions.

It is a triage aid. It never says that code is "not reachable". When it finds no path, the answer is `unknown`. It proves nothing about code it cannot see: calls that are computed at run time, code that a framework calls for you, and packages it could not fetch or index. App and wheel source is parsed with Python's `ast` module. It is never imported or run.

## Install

```
pipx install reachability-triage
uv tool install reachability-triage
```

Either command installs the latest version published on PyPI. If there is none yet, or to run the code on `main`, install from a checkout:

```
git clone https://github.com/raghavpathak30/reachability-triage
cd reachability-triage
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

Install into a virtual environment, as above, or use `pipx install .` or `uv tool install .` in the checkout. A plain `pip install` outside a virtual environment fails on systems that lock the system Python.

It needs Python 3.11 or later. `reachability --version` prints the installed version.

## Quickstart

```
reachability db update
reachability scan <app dir>
```

`db update` downloads the OSV PyPI snapshot into the cache directory. `scan` never downloads a snapshot. It uses the newest one in the cache. If there is none, it stops and tells you to run `db update`.

The first scan of an app is slow, because it downloads wheels: section 42 of [DECISIONS.md](https://github.com/raghavpathak30/reachability-triage/blob/main/DECISIONS.md) records first runs from 19 s (ComfyUI) to 302 s (open-webui, default settings) on the author's machine. At most 150 distributions are fetched by default, so a large app ends with "fetch budget reached" and "closure incomplete". That is not an error. `--max-deps` raises the cap.

`scan` needs the network, because it downloads wheels from `pypi.org` and `files.pythonhosted.org`, and fix-commit diffs from `github.com`. It makes no other request. Use `--offline` to forbid all requests.

## Reading the output

Text is the default. `--format json` gives every finding with all its evidence.

### Groups

The text output starts with the snapshot date, the target Python version, and one line per group. A finding belongs to exactly one group. Groups are listed in this order, and the findings of groups 1 to 3 are printed in full:

| group | name | meaning |
|---|---|---|
| 1 | reachable | a call path of confident links from the app to a target that the advisory names and the fix changed (`path_proven`) |
| 2 | reachable only from tests | the same, but the path starts only in test code |
| 3 | unknown (`PATH_TO_UNCONFIRMED_TARGET`) | the app has a path to a candidate function, but the advisory does not both name it and change it in its fix commit, so the scan does not claim it is the vulnerable one |
| 4 | module imported by app | the app imports the package; no proven path |
| 5 | no target symbol | the scan could not pick a function to look for |
| 6 | package installed not imported | the app's code does not import the package |

Groups 4 to 6 are shown as one line each, with a count per reason code. `--all` also lists every finding of those groups, one line each.

The word "reachable" in the text is the verdict `reachable`, and it always comes with `path_proven`. A scan never says `not_reachable`. If the engine finds no path, the finding is `unknown` with the reason `NO_PATH_FOUND`.

### Evidence levels

Every finding has one level:

- `path_proven`: a confident path to a `high` target (the advisory names the function in code form, and the advisory's own fix commit changes it).
- `module_imported_by_app`: the app imports a module of the package.
- `no_target_symbol`: no function could be chosen as a target.
- `package_installed_not_imported`: no module of the package is in the app's import closure, and no import in the closure points to it.

A `medium` target is any function that differs between the installed and the first fixed release, or that the advisory names. A confident path to one is not `path_proven`. It is `unknown` with `PATH_TO_UNCONFIRMED_TARGET`. Class nodes are never targets.

### Reason codes

An `unknown` finding has one reason code. Each code has a fixed sentence in the output.

| code | what it says |
|---|---|
| `NOT_IMPORTED_BY_APP_CODE` | your code does not import the package; a server, a plugin or a setting that names it as a string can still load it |
| `NO_PATH_FOUND` | the app imports the module, but no call path to the target was found; frameworks often call such code for you |
| `LOW_CONFIDENCE_PATH` | a path exists only through calls that could not be resolved |
| `OPAQUE_CALL` | code on the way to the target makes a call whose target is computed at run time |
| `NAME_ESCAPE` | the target is passed around by name, so it may be called indirectly |
| `NO_APP_ENTRYPOINTS` | no start points were found in the app |
| `NO_FIX_VERSION` | the advisory lists no fixed version |
| `NO_WHEEL_FOR_FIX` | the fixed version has no wheel |
| `NATIVE_ONLY_CHANGE` | the fix changed only compiled or non-Python files |
| `DEPENDENCY_PIN_FIX` | the fix changed only a dependency requirement |
| `NO_CANDIDATE` | neither the advisory text nor the fix points to a Python function; also used when a wheel was not fetched or could not be indexed |
| `NO_WHEEL` | the installed version has no wheel; source packages are never built |
| `SCAN_BUDGET` | the time or size budget ran out before this advisory |
| `PATH_TO_UNCONFIRMED_TARGET` | the app has a path to a candidate function, but the advisory does not both name and change it in its fix commit |

### Closure line

The last line is `closure complete` or `closure incomplete: N gaps`. The closure is the set of modules that the app's code imports, directly or through other modules. A gap is something the scan could not look at: a package it did not fetch, a file it could not parse, a module that another file hides. With gaps, a finding such as `NOT_IMPORTED_BY_APP_CODE` rests on a closure that is not complete. The gaps are listed in the JSON.

### `possible_unseen_importers`

Findings in group 6 carry `possible_unseen_importers` in the JSON `evidence`. It lists packages that the scan could not analyse (for example, not fetched because of the budget, or without a wheel), that the app's code imports, and that depend on the advisory's package in `uv.lock`. Each entry has its dependency chain. Such findings come first inside group 6.

An empty list does not prove that nothing unseen imports the package. A package that was not fetched is matched by import name equal to distribution name only, so `pillow`, which is imported as `PIL`, is missed. The list follows declared dependencies in `uv.lock`, so it can also miss a package that imports another without declaring it. When the input is not a `uv.lock`, the value is `null` and the evidence says `dependency_graph: "unavailable"`.

## Exit codes

| code | meaning |
|---|---|
| 0 | nothing matched `--fail-on` |
| 1 | something matched `--fail-on`, or a malicious package is listed (unless `--fail-on never`) |
| 2 | an error; the message is on stderr |

`--fail-on reachable` is the default. It exits 1 for a finding with the verdict `reachable`. `--fail-on reachable-or-tests` also exits 1 for `reachable_only_from_tests`. `--fail-on never` never exits 1, malicious packages included. An error still exits 2.

A malicious-package advisory is listed under "malicious packages" in the text and in `malicious` in the JSON. It is not a reachability finding, and it exits 1 by default.

A budget that ran out or a gap never causes exit 1 or 2 by itself.

## Offline use and the cache

`--cache-dir` sets one directory for snapshots, wheels and fix-commit diffs. The default is the user cache directory: `$XDG_CACHE_HOME/reachability` or `~/.cache/reachability` on Linux, `~/Library/Caches/reachability` on macOS, and `%LOCALAPPDATA%\reachability` on Windows.

- `reachability scan <app dir> --offline` makes no network request and uses only the cache. A wheel that is missing from the cache is a `not_fetched_offline` gap, and its finding is `NO_CANDIDATE` with a message that says so.
- Wheels stay in the cache. Nothing removes them by itself.
- `reachability cache clear` deletes cached wheels and fix-commit diffs. It never deletes snapshots. It refuses while a scan runs, and on a platform without `fcntl`.
- `--snapshot <zip>` uses a snapshot you name. It needs `--snapshot-sha256 <hex>` or a `<zip>.sha256` file next to it. There is no default hash. The `.sha256` file that `db update` writes detects damage to the local file. It does not show that the upstream data is good.

Other flags of `scan`:

- `--max-deps N`: at most N distributions are fetched (default 150). First-fixed wheels and cache hits count.
- `--timeout SECONDS`: a cap on the analysis (default 600). It does not cover downloads.
- `--python X.Y`: the Python version (3.9 to 3.14) for wheel tags and environment markers. The platform is always CPython on Linux x86_64. The default is the highest version that the lockfile's or `pyproject.toml`'s Python constraint allows, and 3.13 if there is none. The version used is printed in the text header and recorded in the JSON `stats`. The source is always parsed with the Python that runs the scan, so results can differ between Python versions.
- `--member <name>`: chooses a member of a `uv.lock` workspace.
- `--all`: lists every finding in the text output.
- `--verbose`: progress lines on stderr.

## Supported inputs

`reachability scan <app dir>` reads one input, the first that exists in this order: `uv.lock`, `poetry.lock`, `requirements.txt`. The others are noted as ignored.

- `uv.lock`: version 1 files.
- `poetry.lock`: tested on test fixtures only. No real Poetry app was scanned.
- `requirements.txt`: only lines pinned with `==` are matched.

Packages that are not pinned are not matched. In that case the text output starts with a line of the form "N packages are not pinned; they have M known advisories (any version). Pin them to check.", and the JSON has a `hint` that tells you to create a lockfile (`uv lock`, `poetry lock`, or `pip freeze > requirements.txt` in the environment you deploy). The scan never runs a resolver.

## Measured results

These are the results that the project recorded. Each number has its source in [DECISIONS.md](https://github.com/raghavpathak30/reachability-triage/blob/main/DECISIONS.md), named by section. There are no other measurements.

### Five real apps

The scanner was run on five open-source apps at fixed commits (section 38, item 1), with one snapshot passed explicitly, as an installed wheel. Section 42 is the current result; section 38 is the earlier run, on v0.7.0. The section 42 runs used the scanner after the unit S5 fixes, before the determinism fix of section 43 and before the 1.0.0 packaging-note fix. Findings are counted per group of the text output.

| app | findings | groups 1 to 6 | exit | target Python | source |
|---|---|---|---|---|---|
| paperless-ngx | 47 | 0, 0, 0, 37, 10, 0 | 0 | 3.14 | section 42, results 2 |
| private-gpt | 158 | 0, 0, 0, 156, 1, 1 | 0 | 3.11 | section 42, results 2 |
| netbox | 1 | 0, 0, 0, 1, 0, 0 | 0 | 3.14 | section 42, results 2 |
| ComfyUI | 0 | 0, 0, 0, 0, 0, 0 | 0 | 3.14 | section 42, results 2 |
| open-webui, `--python 3.13` | 141 | 2, 0, 17, 80, 33, 9 | 1 | 3.13 | section 42, results 2 |
| open-webui, default | 141 | 2, 0, 17, 84, 32, 6 | 1 | 3.12 | section 42, results 2 |

ComfyUI has no finding because no advisory matches its five pinned packages. Most of its requirements are not pinned, so its output starts with the line "29 packages are not pinned; they have 333 known advisories (any version). Pin them to check." (section 42, results 2).

In section 38 (v0.7.0), open-webui gave the same 141 findings. ComfyUI ended with exit 2 on an internal error, and paperless-ngx and private-gpt were degraded by causes that section 42 then fixed. Those two had 0, 0, 0, 0, 47, 0 and 0, 0, 0, 60, 96, 2 in section 38.

Every output of these runs had zero `not_reachable` verdicts (section 42, results 1, rule a). The scan never says it.

**Proven paths are rare.** The only `path_proven` findings in all five apps are two, and both are in open-webui, the app the scanner was developed against:

- GHSA-3w57-8xmc-8v26 (anyio 4.14.0), final callee `anyio._core._subprocesses:open_process`.
- GHSA-w6j9-cwv2-h6wq (pyjwt 2.13.0), final callee `jwt.api_jwk:PyJWK.__init__`.

The project's author checked both by hand: both final callees are true symbols of their advisories, 2 of 2 (section 42, item 1). That is a check of two findings. It says nothing about how often a finding is right. The same open-webui run has 17 findings in group 3 (`PATH_TO_UNCONFIRMED_TARGET`). None of the other four apps has a finding in group 1, 2 or 3 (section 42, results 2).

### Eval corpus

The project has a corpus of small scan cases with labelled allowed answers, run on a lane with miniature stand-in packages and on a lane with real wheels (section 36).

- The corpus failed its gate G2 on row E6 at the first run, on both lanes. Every hard gate passes only after a one-time change to E6's allowed answers (`NAME_ESCAPE` was added), which the project's author approved after that run. So the corpus meets its gates after a label exception made after the first run. It did not pass as pre-registered. Because the label was widened to admit an answer already seen, E6 passing is not independent evidence for the scan (section 36, items 1, 2 and 6).
- Of the five G3 rows (the rows that test whether a path is found), only E1b ends as `path_proven`. E1r, E3r, E5 and T8 pass as `unknown`. Each stops at a step the scan does not resolve: a method called on the result of a constructor (E1r, E3r), a call of a module-level instance (E5), or a property read (T8). Even a complete path in those four would end as `PATH_TO_UNCONFIRMED_TARGET`, because their targets are `medium`. So the corpus does not show that the scan finds those paths (section 36, item 4).

### Targets, not findings: the dataset comparison

[dataset/v0.1](https://github.com/raghavpathak30/reachability-triage/blob/main/dataset/v0.1/README.md) has 25 advisories with labelled functions. Section 40 compared the targets that the scanner picks with those labels. The comparison ran before the S5 fixes. lightrag-hku is the only advisory that was run again with the method of section 40. After the S5 fixes the scanner does pick the labelled function, as a `medium` target. It is still counted as unmatched, only because the label writes `<locals>` in the name and the matching rule of section 40 needs an exact name (section 42, results 7). The section 42 scan of private-gpt also matched two of the 25 advisories (section 42, results 5). The labelled symbols were not among the listed targets of either, and both lists were cut at 20: nltk GHSA-x8q7-6c7m-52gw (as in section 40), and Pillow GHSA-254f-3936-288h, scanned at 10.4.0 while the label is for 12.3.0. The earlier comparison of section 40 used 12.3.0 and matched 1 of Pillow's 2 symbols.

| measure | result | source |
|---|---|---|
| label recall: label symbols among the targets | 23 of 38 (60.5%) | section 40, results |
| advisories with all, some, none of their label symbols found | 12, 2, 10 of 24 | section 40, results |
| high-target precision: high targets that are label symbols | 11 of 12 (91.7%) | section 40, results |
| advisories that have a high target | 8 of 25 | section 40, results |

The sample is small: the 12 high targets come from 8 advisories. One high target is wrong: label-studio's `playground_replacements`, a helper that the fix deletes. Of the 15 label symbols not found, 9 were cut by the cap of 20 targets (section 40, results).

These figures describe which function the scanner picks as a target. They do not say how often a finding is right. This README makes no claim about the correctness of findings.

## Limits

- Python only. The scan reads Python source and nothing else.
- The scan always picks wheels and evaluates markers for CPython on Linux x86_64, whatever machine runs it. There is no flag to change that (`src/reachability/scan/target.py:31-45`; section 42, item 5).
- Static analysis. Source is parsed with `ast` and never run. Calls that are computed at run time, code that frameworks call for you, and attribute reads such as `request.form` are not followed. Results can differ between Python versions, because the source is parsed with the Python that runs the scan (section 37).
- "Reachable" means a call path exists. It does not mean the flaw is exploitable. Example: the anyio finding in open-webui (GHSA-3w57-8xmc-8v26) has a path that reaches `open_process`, but the flaw needs the `extra_groups` argument, and that path never passes it.
- What counts as a start point (`src/reachability/index/entrypoints.py`): a top-level `if __name__ == "__main__":` (not nested, not an `elif`); a function in `[project.scripts]` or `[project.gui-scripts]` of `pyproject.toml`; a function or method with a decorator whose last name is `get`, `post`, `put`, `delete`, `patch`, `head`, `options`, `route`, `websocket` or `api_route` (not `patch` of `unittest.mock` or `mock`), `task`, `shared_task` or `command`. These do not count: Django views and URLconf, Starlette `Route(...)` lists, top-level code in a module without a `__main__` guard, class decorators, and `setup.py` or Poetry scripts. A test file is a file named `test_*.py` or `*_test.py`, or a file under a directory named `tests` or `test`. A start point in a test file is never an app start point: it only gives `reachable_only_from_tests`. Other test layouts, such as Django `tests.py` or a `testing/` directory, are still treated as app code. A bare, uncalled `@mock.patch` outside a test file is still read as a route (section 45).
- Because of that list, the zero counts in groups 1 to 3 for paperless-ngx and netbox (section 42, results 2) are weak evidence. Those apps are Django apps, and their views are not start points for the scan.
- Proven paths are rare. A path is `path_proven` only to a `high` target, and a `high` target needs the advisory to name the function in code form and the fix commit to change it. A path to a `medium` target is never `path_proven`. The scan resolves calls with its own rules plus five link rules; calls it cannot resolve stop a path (section 36, item 4; section 42, results 3).
- No Poetry app was scanned. `poetry.lock` support is tested on fixtures only (section 38, item 1).
- A file that starts with a UTF-8 byte order mark is not parsed. It is reported as an `unparsed_file` gap. This is open and not fixed in 1.0.1 (section 43, item 5; section 42, results 6).
- The scan keeps at most 20 target functions per advisory. The cap can cut functions that the fix commit changed: it cost 9 of the 15 label symbols that the comparison did not find (`MAX_TARGETS` in `src/reachability/scan/targets.py`; section 40).
- A wheel over 100 MB is not fetched (`MAX_DOWNLOAD_BYTES` in `src/reachability/scan/fetch.py`). Two open-webui rows of the dataset have no target for this reason (section 40).
- A fix commit is read only when the advisory links a commit in the same GitHub repository. Any failure to get the diff is a `fix_commit_unavailable` gap. Without the diff, a `reachable` finding can become `unknown`, and the exit code can be 0. Run the scan again if you see this gap.
- When a wheel fetch fails, the finding says "Neither the advisory text nor the fix points to a Python function", which is not the cause. Some messages also print internal placeholder ids such as `?:__init__` as if they were the target. Both are open (section 42, results 10; section 38, results 7, B5).
- `possible_unseen_importers` can miss an importer, as described above, so an empty list proves nothing.
- Closure gaps. All five apps above ended with `closure incomplete` (section 42, results 2). The text prints the gap count, and the JSON lists the gaps.
- The snapshot is a local copy. A scan does not update it. The `.sha256` file detects damage to the local file only.
- Packages that are not pinned are counted, not matched.

## Dataset

[dataset/v0.1](https://github.com/raghavpathak30/reachability-triage/blob/main/dataset/v0.1/README.md) holds 25 PyPI advisories with a fix commit, each with the functions that hold the vulnerable behaviour, written as `module:qualname`. It was made to check which functions a reachability scanner picks as targets. One drafter (Claude) and one checker (Raghav) made the labels, and the checker changed none of them. That does not show that the labels are right. Its README has the selection rule, the label schema and the problems found in the advisory data.

## Licence

The code is Apache-2.0 ([LICENSE](https://github.com/raghavpathak30/reachability-triage/blob/main/LICENSE)). The dataset in `dataset/v0.1` is CC-BY-4.0 ([its LICENSE](https://github.com/raghavpathak30/reachability-triage/blob/main/dataset/v0.1/LICENSE)). The scanner reads advisory data from OSV at run time; the data credits are in [NOTICE](https://github.com/raghavpathak30/reachability-triage/blob/main/NOTICE).

## How to cite

[CITATION.cff](https://github.com/raghavpathak30/reachability-triage/blob/main/CITATION.cff) names the software. Plain text:

- Software: Raghav Pathak, reachability-triage, version 1.0.1, https://github.com/raghavpathak30/reachability-triage
- Dataset: Raghav Pathak, Symbol dataset v0.1, https://github.com/raghavpathak30/reachability-triage/tree/main/dataset/v0.1 (labels drafted by Claude, checked by Raghav)

`CITATION.cff` lists the dataset as a reference of type `data`. This is the nearest place that CFF 1.2.0 offers, because one file describes one work, and it is not a perfect fit.

## The old web service

An earlier version of this project was a web service with a worker and an LLM triage agent. It is not part of this package and is not supported. Its code is on the branch `archive/service` (tag `service-final`), not on `main`.
