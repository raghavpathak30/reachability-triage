# reachability-triage

`reachability` is a command-line tool for Python apps. It reads the app's pinned dependencies and matches them against a local snapshot of OSV advisories. For each advisory it fetches the installed wheel and the first fixed wheel, finds the functions that the fix changed, and builds one index of the app plus those wheels. Then it checks whether the app's code has a call path to one of those functions.

It is a triage aid. It never says that code is "not reachable". When it finds no path, the answer is `unknown`. It proves nothing about code it cannot see: calls that are computed at run time, code that a framework calls for you, and packages it could not fetch or index. App and wheel source is parsed with Python's `ast` module. It is never imported or run.

## Install

```
pipx install reachability-triage
uv tool install reachability-triage
```

The PyPI package starts with v1.0.0. It needs Python 3.11 or later. `reachability --version` prints the installed version.

## Quickstart

```
reachability db update
reachability scan <app dir>
```

`db update` downloads the OSV PyPI snapshot into the cache directory. `scan` never downloads a snapshot. It uses the newest one in the cache. If there is none, it stops and tells you to run `db update`.

`scan` needs the network, because it downloads wheels from `pypi.org` and `files.pythonhosted.org`, and fix-commit diffs from `github.com`. It makes no other request. Use `--offline` to forbid all requests.

## Reading the output

Text is the default. `--format json` gives every finding with all its evidence.

### Groups

The text output starts with the snapshot date, the target Python version, and one line per group. A finding belongs to exactly one group. Groups are listed in this order, and the findings of groups 1 to 3 are printed in full:

| group | name | meaning |
|---|---|---|
| 1 | reachable | a call path of confident links from the app to a target that the advisory names and the fix changed (`path_proven`) |
| 2 | reachable only from tests | the same, but the path starts only in test code |
| 3 | unknown (`PATH_TO_UNCONFIRMED_TARGET`) | the app calls a function that the fix changed, but the advisory does not also name it, so the scan does not claim it is the vulnerable one |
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

A confident path to a `medium` target is not `path_proven`. It is `unknown` with `PATH_TO_UNCONFIRMED_TARGET`. Class nodes are never targets.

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
| `PATH_TO_UNCONFIRMED_TARGET` | the app reaches a function the fix changed, but the advisory does not also name it |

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

`--fail-on reachable` is the default. It exits 1 for a finding with the verdict `reachable`. `--fail-on reachable-or-tests` also exits 1 for `reachable_only_from_tests`. `--fail-on never` always exits 0, malicious packages included.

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
- `--python X.Y`: the Python version (3.9 to 3.14) for wheel tags and environment markers. The default is the highest version that the lockfile's or `pyproject.toml`'s Python constraint allows, and 3.13 if there is none. The version used is printed in the text header and recorded in the JSON `stats`. The source is always parsed with the Python that runs the scan, so results can differ between Python versions.
- `--member <name>`: chooses a member of a `uv.lock` workspace.
- `--all`: lists every finding in the text output.
- `--verbose`: progress lines on stderr.

## Supported inputs

`reachability scan <app dir>` reads one input, the first that exists in this order: `uv.lock`, `poetry.lock`, `requirements.txt`. The others are noted as ignored.

- `uv.lock`: version 1 files.
- `poetry.lock`: tested on test fixtures only. No real Poetry app was scanned.
- `requirements.txt`: only lines pinned with `==` are matched.

Packages that are not pinned are not matched. In that case the text output starts with a line of the form "N packages are not pinned; they have M known advisories (any version). Pin them to check.", and the JSON has a `hint` that tells you to create a lockfile (`uv lock`, `poetry lock`, or `pip freeze > requirements.txt` in the environment you deploy). The scan never runs a resolver.
