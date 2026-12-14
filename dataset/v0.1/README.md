# Symbol dataset v0.1

25 PyPI security advisories, each with the Python functions that hold the vulnerable behaviour. The labels were made to check which functions a reachability scanner picks as targets. They are small in number and were made by one drafter and one checker. Read "How the labels were made" before you rely on them.

Files in this folder:

- `labels.json`: all 25 labels in one list, sorted by `id`.
- `labels/`: the same labels in six batch files (`batch1.json` to `batch5.json`, `reserve1.json`). `merge_labels.py` builds `labels.json` from them; `python dataset/v0.1/merge_labels.py --check` fails if the two differ.
- `SELECTION.md`, `select_advisories.py`, `selection.json`, `replacements.json`: how the 25 were chosen.
- `LICENSE`: CC-BY-4.0 (see "Licence").

## What a label says

Each label names the functions or methods that hold the vulnerable behaviour, as `module:qualname`, in the form that a wheel of the affected version imports them. The label comes from the advisory text and the fix commit only.

| field | meaning |
|---|---|
| `id` | GitHub advisory id (GHSA) |
| `package` | PyPI distribution name |
| `affected_version` | the last affected release used |
| `fixed_version` | the first fixed release used |
| `fix_commits` | the commit URLs used |
| `category` | `symbol`, `no_python_symbol` or `unclear` |
| `true_symbols` | list of `module:qualname`; empty unless `category` is `symbol` |
| `evidence` | one or two sentences that cite the fix diff as `file:line` |
| `confidence` | `high` or `medium` |
| `drafted_by` | who wrote the draft |
| `checked_by` | who checked it |
| `changed_on_check` | true if the checker changed the draft |

Two conventions:

1. A symbol is `module:__qualname__`. A nested function keeps `<locals>`, for example `lightrag.api.routers.document_routes:create_document_routes.<locals>.upload_to_input_dir`. The reachability scanner joins nested names with a dot and writes no `<locals>`, so such a label and the scanner's spelling never compare equal as text (`DECISIONS.md` section 40, item 4a).
2. The labelled symbol is the place where the fix adds the missing check. It is not an unchanged sink and not an unchanged caller.

Counts in this version, recounted from `labels.json`:

- 25 labels. `category`: 24 `symbol`, 1 `no_python_symbol`, 0 `unclear`.
- `confidence`: 21 `high`, 4 `medium`.
- 38 label symbols in total.

The one `no_python_symbol` label is blender-mcp (GHSA-4h8q-hh2j-755w). Its vulnerable code is in `addon.py`, which users install into Blender. It is not in the PyPI wheel, so the dist has no Python symbol for it.

## How the 25 were selected

The rule and the script were committed before the selection was run. `SELECTION.md` holds the rule; `select_advisories.py` applies it; `selection.json` holds the result.

- Source: the OSV PyPI snapshot `osv-pypi-2026-12-12.zip`, sha256 `465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa`.
- An advisory is eligible if all seven checks hold, in this order: (1) the id is a GHSA id; (2) it is not withdrawn; (3) it was published from 2025-01-01 to 2026-11-30, inclusive; (4) it affects exactly one PyPI package; (5) it has an ECOSYSTEM range with a `fixed` event; (6) a reference is a GitHub commit URL; (7) its id appears nowhere in the reachability-triage repository text files and nowhere in the open-webui scan output that was given to the script, because the scanner output for those advisories had already been seen.
- Records dropped, by the first check that failed (`selection.json`, `excluded_by_rule`): not a GHSA id 20218; withdrawn 265; published outside the window 3485; not exactly one PyPI package 77; no fixed version 377; no GitHub commit link 907; already seen 102. That leaves 1844 eligible advisories.
- Draw: `random.Random(20261213).sample` of the sorted eligible ids, 35 ids. The first 25 are the primary set and the next 10 are reserves, in order.
- Amendments to the rule: none (`SELECTION.md`, "Amendments").
- A primary advisory is replaced by the next reserve only if every fix commit is unreachable, or if the linked commits are not the fix and no other fix commit is linked. An advisory whose fix changes no Python code is not replaced; it is labelled `no_python_symbol`.

One replacement was made (`replacements.json`). Position 12, GHSA-x97m-qp5c-w9xj (strawberry-graphql), was replaced by reserve 1, GHSA-48g7-3x6r-xfhp (keras). The reason recorded: "the linked commits are not the fix and no other fix commit is linked". The only linked commit, `9315ef80a621ae50ca0bc5c82f560ca4ee7e47a9`, is the commit that introduced the bug, according to the advisory.

## Problems found in the advisory data

These are in the `evidence` text of the labels. They show that the advisory text cannot be used as it is for all of these 25.

- lightrag-hku (GHSA-v9w6-9hq9-33ch): the advisory's range says fixed in 1.3.8. Both 1.3.8 and 1.3.9 are older than the fix commit. 1.4.0 is the first release with the fix, so the label uses 1.3.9 as affected and 1.4.0 as fixed.
- mlflow (GHSA-xch3-2f9x-wh9f): the advisory text says "before v3.7.0", but the v3.7.0 tag still has the vulnerable `os.system` call. 3.7.0 is affected, which matches the range (fixed in 3.8.0rc0).
- backend.ai (GHSA-ww28-4m4v-cq4j): the code ships in the `backend.ai-manager` dist. The dist named `backend.ai` is an old meta-package whose last release is 22.3.0. The label is `medium` confidence for this reason.
- blender-mcp (GHSA-4h8q-hh2j-755w): the vulnerable code is not in the PyPI wheel, so the label is `no_python_symbol`.
- strawberry-graphql (GHSA-x97m-qp5c-w9xj): replaced, because no fix commit is linked (see above).

## How the labels were made, and what that does not show

- Claude (Opus 5.5) drafted every label from the advisory text and the fix diff. `drafted_by` is `Claude (Opus 5.5)` on all 25.
- Raghav checked every label. `checked_by` is `Raghav` on all 25.
- `changed_on_check` is `false` on all 25. The checker changed no draft.
- One label that was already checked was then corrected by the drafter, before the freeze: keras, GHSA-48g7-3x6r-xfhp (commit `d143ab1`). Its nested symbol was written as the enclosing function, `keras.src.models.functional:functional_from_config`, and was renamed to the `__qualname__` form, `keras.src.models.functional:functional_from_config.<locals>.process_layer`. `changed_on_check` stays `false` on it, because the checker did not make the change.
- No label was drafted with any reachability-triage output for that advisory in view. The scanner was not run on these advisories until all 25 labels were committed.

That is one drafter and one checker, with zero changes on check. It does not show that the labels are right. A second drafter, or a check against the maintainers of each project, has not been done. Zero changes can mean that the drafts were good. It can also mean that one person agreed with another reader's work. This dataset cannot tell the two apart.

## Scanner targets against these labels

After the labels were frozen, the targets that the reachability scanner picks for each advisory were compared with the labels. This is a report. No label was changed because of it (`DECISIONS.md` section 40; the run is dated 14 Dec 2026).

This comparison was run on commit `bf5bf98`, before the fixes of unit S5 (`DECISIONS.md` section 42). lightrag-hku is the only advisory that was run again with the method of section 40. After the S5 fixes the scanner does pick the labelled function, as a `medium` target. It is still counted as unmatched, only because the label writes `<locals>` in the name and the matching rule of section 40 needs an exact name (section 42, results 7). The section 42 scan of private-gpt also matched two of the 25 advisories (section 42, results 5). The labelled symbols were not among the listed targets of either, and both lists were cut at 20: nltk GHSA-x8q7-6c7m-52gw (as in section 40), and Pillow GHSA-254f-3936-288h, scanned at 10.4.0 while the label is for 12.3.0. The earlier comparison of section 40 used 12.3.0 and matched 1 of Pillow's 2 symbols.

A target matches a label symbol when module and qualname are equal. Nothing else is normalised, except that a package's `__init__` module is the package.

| measure | result |
|---|---|
| label recall: label symbols found among the scanner's targets | 23 of 38 (60.5%) |
| advisories with all, some, none of their label symbols found | 12, 2, 10 of 24 |
| high-target precision: high targets that are label symbols | 11 of 12 (91.7%) |
| advisories that have a high target | 8 of 25 |
| advisories with no target at all | 6 of 25 |
| `no_python_symbol` label where the scanner also gives no target | 1 of 1 |

The sample is small: the 12 high targets come from 8 advisories. The one wrong high target is label-studio's `playground_replacements`, a helper that the fix deletes.

The 15 label symbols that were not found: 9 were cut by the scanner's cap of 20 targets, 3 are in wheels that could not be fetched (two open-webui wheels over the 100 MB cap, and a backend.ai release that does not exist on PyPI), 1 is in a dist that the scanner dropped at that time (lightrag-hku), 1 differs only in spelling (pgadmin4), and 1 was neither changed in the release nor named in the advisory (picklescan).

These figures describe which functions the scanner picks as targets. They are not a measure of how often a scan finding is right, and no claim about the correctness of findings is made here.

## Attribution

The advisory text behind these labels comes from the GitHub Advisory Database and the PyPA Advisory Database, as distributed by OSV (https://osv.dev). Both are licensed under CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/). The GitHub Advisory Database is at https://github.com/advisories and the PyPA Advisory Database at https://github.com/pypa/advisory-database. The labels are derived work. They give advisory identifiers and quote short parts of the advisories and fix diffs. They are not statements by those sources.

## Licence

The dataset in this folder is licensed under CC-BY-4.0. The full text is in `LICENSE` here (https://github.com/raghavpathak30/reachability-triage/blob/main/dataset/v0.1/LICENSE). The code in the rest of the repository is Apache-2.0 (https://github.com/raghavpathak30/reachability-triage/blob/main/LICENSE).
