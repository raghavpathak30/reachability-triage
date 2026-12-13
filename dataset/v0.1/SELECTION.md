# Symbol dataset v0.1: selection and labelling rules

Pre-registered. This file and `select_advisories.py` are committed before
`selection.json` is generated and before any label is written. Nothing here is
edited after that; a change is a new dated line under "Amendments".

## What the dataset is

For each selected PyPI advisory: the Python functions or methods that hold the
vulnerable behaviour, written as `module:qualname` in the form a wheel of the
affected version imports them. It is built by hand from the advisory text and
the fix commit only.

## Selection

Source: the pinned OSV PyPI snapshot `osv-pypi-2026-12-12.zip`, sha256
`465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa`.

An advisory is eligible if all of these hold, checked in this order:
1. its id is a GHSA id (PYSEC and other aliases are skipped, so no advisory
   is counted twice);
2. it is not withdrawn;
3. its `published` date is between 2025-01-01 and 2026-11-30, inclusive;
4. it affects exactly one PyPI package;
5. it has at least one ECOSYSTEM range with a `fixed` event;
6. at least one reference is a GitHub commit URL
   (`https://github.com/<owner>/<repo>/commit/<sha>`), of any reference type;
7. its id appears nowhere in the reachability-triage repository's text files
   and nowhere in the open-webui scan output given with `--exclude-file`.
   These are advisories whose scanner output we have already seen.

The eligible ids are sorted, then `random.Random(20261213).sample` draws 35:
the first 25 are the primary set, the next 10 are reserves, in order.

## Reserves

A primary advisory is replaced by the next unused reserve only for one of
these reasons, recorded with the replacement:
- every linked fix commit is unreachable (404 or private);
- the linked commits are not the fix (for example a version-bump commit, or a
  commit in another project), and no other fix commit is linked.

An advisory whose fix changes no Python code (C, Rust, config, a dependency
pin) is NOT replaced. It is labelled `no_python_symbol`, because that is a
real and common outcome the dataset should count.

## Labels

One JSON object per advisory:
- `id`, `package`, `affected_version` (the last affected release used),
  `fixed_version`;
- `fix_commits`: the commit URLs used;
- `category`: `symbol`, `no_python_symbol` or `unclear`;
- `true_symbols`: list of `module:qualname`, empty unless `category` is
  `symbol`;
- `evidence`: one or two sentences citing the fix diff as `file:line`;
- `confidence`: `high` or `medium`;
- `drafted_by`, `checked_by`, and `changed_on_check`: true if the checker
  changed the draft.

## Blinding

- No label is drafted with any reachability-triage output for that advisory in
  view. The scanner is not run on these advisories, and their targets are not
  computed, until all 25 labels are committed (frozen).
- After freezing, the scanner's `named`, `changed` and `high` targets for each
  advisory may be compared with the labels. That comparison is reported; the
  labels are never edited because of it.
- Drafts come from Claude, using the advisory text and the fix diff only.
  Raghav checks each one. The number of drafts changed on check is reported
  with the dataset.

## Amendments

(none)
