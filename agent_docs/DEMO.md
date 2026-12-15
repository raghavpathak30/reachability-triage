# Demo: one scan of open-webui

This is one real run of the `reachability` command on open-webui, an open-source Python app. It is the app the scanner was developed against. The run used the 1.0.0 wheel with default settings. The saved text output is excerpted below, with nothing changed.

## What was run

- The wheel was built from the branch commit `6dc33f4` (version 1.0.0, before any tag existed), and installed alone, with its one dependency `packaging` 26.4, into a new virtual environment. `PYTHONPATH` was not set. The wheel's sha256 is `379f738119b998d5bcf5a0e18a75a571ee02826081f6bd987bf6c877d40740cd`.
- open-webui at commit `b0e6098e940942281d9c83f3529ea117287a3a22`, read from its `uv.lock`. The app is parsed. It is never built, installed or run.
- The snapshot was `osv-pypi-2026-12-12.zip`, passed with its sha256.
- The cache directory and the Python version are the defaults. The scan chose Python 3.12 because `uv.lock` says `requires-python ">=3.11, <3.13.0"` (line 2 of the output).

The command (the author's home directory is written as `~` here; the run used the full path):

```
reachability scan ~/reachability-research/apps/open-webui --snapshot ~/osv-snapshots/osv-pypi-2026-12-12.zip --snapshot-sha256 465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa
```

The exit code was 1, because two findings are `reachable`. Nothing was written to stderr.

## The output (lines 1 to 36 of 129)

Read this first. These two are the only `path_proven` findings in all five apps that the project scanned (`DECISIONS.md` sections 38 and 42), and both are in open-webui, the app the scanner was developed against. Do not read them as how often the scanner finds a proven path in other apps.

```
advisories as of 2026-12-12
target Python 3.12 (uv.lock requires-python ">=3.11, <3.13.0")
group 1 reachable: 2
group 2 reachable only from tests: 0
group 3 unknown (PATH_TO_UNCONFIRMED_TARGET): 17
group 4 module imported by app: 84 (LOW_CONFIDENCE_PATH 83, OPAQUE_CALL 1)
group 5 no target symbol: 32 (NO_FIX_VERSION 30, NATIVE_ONLY_CHANGE 1, NO_WHEEL 1)
group 6 package installed not imported: 6 (NOT_IMPORTED_BY_APP_CODE 6)
141 advisories matched on pinned packages: 2 reachable, 0 reachable only from tests, 139 unknown
GHSA-3w57-8xmc-8v26 anyio 4.14.0: reachable (path_proven)
  app/backend/open_webui/routers/automations.py:235 open_webui.routers.automations:create_new_automation -> open_webui.utils.recurrence:validate_rrule
  app/backend/open_webui/utils/recurrence.py:131 open_webui.utils.recurrence:validate_rrule -> open_webui.utils.recurrence:_get_next_occurrences
  app/backend/open_webui/utils/recurrence.py:107 open_webui.utils.recurrence:_get_next_occurrences -> anyio.to_process:run_sync
  anyio/anyio/to_process.py:151 anyio.to_process:run_sync -> anyio._core._subprocesses:open_process
  fix: upgrade anyio 4.14.0 -> 4.14.2
GHSA-w6j9-cwv2-h6wq pyjwt 2.13.0: reachable (path_proven)
  app/backend/open_webui/main.py:3055 open_webui.main:oauth_backchannel_logout -> open_webui.utils.oauth:OAuthManager.handle_backchannel_logout
  app/backend/open_webui/utils/oauth.py:2427 open_webui.utils.oauth:OAuthManager.handle_backchannel_logout -> jwt.api_jwk:PyJWKSet.from_dict
  pyjwt/jwt/api_jwk.py:162 jwt.api_jwk:PyJWKSet.from_dict -> jwt.api_jwk:PyJWKSet.__init__
  pyjwt/jwt/api_jwk.py:147 jwt.api_jwk:PyJWKSet.__init__ -> jwt.api_jwk:PyJWK.__init__
  fix: upgrade pyjwt 2.13.0 -> 2.14.0
GHSA-5p39-cfhj-2xmp anyio 4.14.0: unknown (PATH_TO_UNCONFIRMED_TARGET)
  app/backend/open_webui/routers/automations.py:235 open_webui.routers.automations:create_new_automation -> open_webui.utils.recurrence:validate_rrule
  app/backend/open_webui/utils/recurrence.py:131 open_webui.utils.recurrence:validate_rrule -> open_webui.utils.recurrence:_get_next_occurrences
  app/backend/open_webui/utils/recurrence.py:107 open_webui.utils.recurrence:_get_next_occurrences -> anyio.to_process:run_sync
  anyio/anyio/to_process.py:151 anyio.to_process:run_sync -> anyio._core._subprocesses:open_process
  fix: upgrade anyio 4.14.0 -> 4.14.2
GHSA-82r6-8w77-94w6 anyio 4.14.0: unknown (PATH_TO_UNCONFIRMED_TARGET)
  app/backend/open_webui/routers/automations.py:235 open_webui.routers.automations:create_new_automation -> open_webui.utils.recurrence:validate_rrule
  app/backend/open_webui/utils/recurrence.py:131 open_webui.utils.recurrence:validate_rrule -> open_webui.utils.recurrence:_get_next_occurrences
  app/backend/open_webui/utils/recurrence.py:107 open_webui.utils.recurrence:_get_next_occurrences -> anyio.to_process:run_sync
  anyio/anyio/to_process.py:151 anyio.to_process:run_sync -> anyio._core._subprocesses:open_process
  fix: upgrade anyio 4.14.0 -> 4.14.2
GHSA-cg8m-r9f2-5wm2 black 26.5.1: unknown (PATH_TO_UNCONFIRMED_TARGET)
  app/backend/open_webui/routers/utils.py:33 open_webui.routers.utils:format_code -> black:format_str
  fix: upgrade black 26.5.1 -> 26.10.1
```

`reachable` means a call path exists. It does not mean the flaw is exploitable. The anyio path above reaches `open_process`, but the flaw (GHSA-3w57-8xmc-8v26) needs the `extra_groups` argument, and that path never passes it.

### The end of the output

The last two lines of the same file, with the first line shortened here (the real line lists 149 package names; `...` marks what was cut):

```
fetch budget reached; not fetched: jsonschema, jsonschema-specifications, kubernetes, langchain-classic, ...
closure incomplete: 153 gaps (see --format json)
```

This scan did not look at everything. The default budget is 150 distributions, and 149 packages were not fetched. So the findings that are `unknown`, and those in the group "package installed not imported", rest on an incomplete closure. Read them with that in mind. `--max-deps` raises the cap.

The first lines say how many findings are in each group. Of 141 findings, 2 are `reachable`, 17 are `unknown (PATH_TO_UNCONFIRMED_TARGET)`, and 122 are in groups 4 to 6, which the text shows only as counts. `unknown` does not mean safe. It means the scan could not tell. The README explains each group and reason code.

For each `reachable` finding, the lines under it are the call path, one call per line, from the app's code to the function that the fix changed. The `fix:` line says which version removes the advisory.

The author checked the final callee of these two findings by hand, and both are true symbols of their advisories (`DECISIONS.md` section 42, item 1). That is a check of two findings.

## What can differ when you run it

- With `--python 3.13`, the groups 4 to 6 count 80, 33 and 9 findings instead of 84, 32 and 6; the other counts stay the same (`DECISIONS.md` section 42).
- The scan fetches the fix-commit diffs from github.com. If github.com refuses a diff, or serves it later than before, a finding can change. A different snapshot gives different counts too.
- The first run downloads the wheels and is slow. `DECISIONS.md` section 42 records 302 s for a first run of this app with the default Python version, and 137 s for a second run with the cache filled. Your times will differ.

## Run it on your own app

```
reachability db update
reachability scan <app dir>
```

The app directory needs a `uv.lock`, a `poetry.lock` or a `requirements.txt` with pinned versions. Add `--format json` for the full result, or `--all` to list every finding in the text output.

## Files of this run

These files are on the author's machine, not in this repository.

- Text output: `~/reachability-research/s4b2-2026-12-15/g3-text.txt`, sha256 `b987fe95906a433959302304d80f6bd5e1c93c6e57ea07d4ea8892cbea90f382`.
- JSON output of the same command with `--format json`: `g3-json.json` in that folder, sha256 `fb7c43b3623f98cb23ea8e90dba934fbb4ecd2da5ee526fb644bf17535c32597`.
- The commands: `g3-commands.txt` in that folder.

## The recording

`demo.tape` in the repository root records the same command with [vhs](https://github.com/charmbracelet/vhs). The tape was written from the vhs README and has not been run: vhs was not installed where this was written. Raghav records the GIF.
