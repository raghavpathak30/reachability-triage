# Data and academic foundations for function-level vulnerability reachability in Python (state as of 2026-11-16)

Conventions used in these notes:

- "MEASURED 2026-11-16" marks a number I computed myself on that date from a primary data dump (method given inline). These are not quoted from any publication, so cite them as "own measurement of <dump URL>".
- Every other fact carries the date of the source. Where a figure is only confirmable as of an earlier date, that is flagged.
- Vendor figures are labelled as vendor claims.

## 1. Advisory data with symbol-level info for PyPI: where does it exist and how complete is it?

### Takeaway
The OSV schema has a slot for PyPI symbols (`affected[].ecosystem_specific.imports` in PYSEC records, `affected_functions` in GHSA records), but in the public data it is essentially empty: 2 of 7,987 PYSEC records and 0 of 6,872 GitHub-reviewed pip advisories carry any function annotation as of mid-November 2026. Go is the only ecosystem with usable public symbol data (956 of 1,241 reviewed Go reports, 77%), so any Python reachability tool has to derive vulnerable symbols itself, typically from fix commits.

### Cited Findings

Schema and format
- The PyPA advisory database states that entries "can include details on specific code elements of a package that are vulnerable", using an `imports` array under `ecosystem_specific` whose items carry an `attribute` and a list of `modules` (e.g. attribute `ImageFont`, module `PIL`). Repo license CC-BY-4.0, 380 stars, last push 2026-11-14 (repo metadata read 2026-11-16) — [pypa/advisory-database](https://github.com/pypa/advisory-database)
- The Go variant uses a different shape: `ecosystem_specific.imports[]` with `path` plus a `symbols` list; if symbols are omitted, any program importing the package is treated as vulnerable — [Go vuln osv.go](https://go.googlesource.com/vuln/+/v1.1.2/internal/osv/osv.go)
- The OSV schema repo is active (277 stars, Apache-2.0, last push 2026-11-15, read 2026-11-16) — [ossf/osv-schema](https://github.com/ossf/osv-schema)

Actual coverage, PyPI (MEASURED 2026-11-16)
- OSV PyPI dump (`all.zip`, latest record `modified` timestamp 2026-11-14T11:45Z): 7,987 PYSEC records, 6,872 GHSA records, 12 OSV- records, 12,059 MAL (malware) records. Records with any `ecosystem_specific.imports`: **2 of 7,987 PYSEC (0.03%)**, both for the package `local-operator` (PYSEC-2026-4009 and PYSEC-2026-4010, published 2026-09-05). Records with `affected_functions` anywhere in `affected`: **0**. The only `ecosystem_specific` keys present in the whole PyPI dump are `imports` (2 records) and `severity`/`fixed_range` on the 12 OSV- records. Method: download the zip, parse every JSON, count per ID prefix — [OSV PyPI all.zip](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip)
- GitHub Advisory Database, global advisories REST API, `ecosystem=pip&type=reviewed`, full pagination: 6,873 reviewed pip advisories (259 withdrawn); advisories with a non-empty `vulnerabilities[].vulnerable_functions`: **0**. The same query returned 0 for go (5,118 reviewed), npm (8,143), maven (7,252) and rubygems (1,213). Spot checks of individual Pillow advisories (GHSA-56pw-mpj4-fxww, GHSA-3f63-hfp8-52jq, GHSA-8ghj-p4vj-mr35) return `vulnerable_functions: []` — [GitHub REST: global security advisories](https://docs.github.com/en/rest/security-advisories/global-advisories)
- Cross-check on the raw repository: streaming the `main` tarball of `github/advisory-database` and scanning every file under `github-reviewed/` (37,810 advisory files, 12,021 PyPI `affected` entries) finds **zero** occurrences of `"affected_functions"` and zero of `"ecosystem_specific"`. Repo: CC-BY-4.0, 2,557 stars, last push 2026-11-16 — [github/advisory-database](https://github.com/github/advisory-database)
- Historical context: on 2022-04-15 GitHub announced the Dependabot "vulnerable function calls" Python beta and said "we have details of vulnerable functions for 79 Python advisories from the pip ecosystem", promising to "continue backfilling data on vulnerable functions for Python advisories through the beta" and to "make it possible for anyone to view affected functions in GitHub's advisory database". The discussion page shows no later coverage numbers and no deprecation notice; its only later activity is an unrelated comment from June 2025 — [GitHub community discussion 15010](https://www.Github.com/orgs/community/discussions/15010)
- Fix-commit availability (MEASURED 2026-11-16, same PyPI dump), which is what a patch-derived approach needs: 4,451 of 7,987 PYSEC records (55.7%) and 4,381 of 6,872 GHSA records (63.8%) have a reference of type `FIX` or a URL containing `/commit/`; 1,569 PYSEC records (19.6%) have a `GIT`-type range. These are upper bounds on usable patches, since a commit URL is not always the fix — [OSV PyPI all.zip](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip)

Comparison with Go (MEASURED 2026-11-16)
- OSV Go dump (latest `modified` 2026-11-14T13:12Z): 4,820 GO- records. By `database_specific.review_status`: REVIEWED 1,241, of which **956 (77.0%) carry symbols**; UNREVIEWED 3,560, of which 43 (1.2%) carry symbols; 19 with no status, 11 with symbols. Overall 1,010 of 4,820 (21.0%). So "symbols for nearly every entry" is true only of the reviewed subset; three quarters of GO- records are now unreviewed imports with no symbols — [OSV Go all.zip](https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip)
- Go's documentation defines the status field: absent means REVIEWED; REVIEWED means "a member of the Go team has reviewed the report, and where appropriate, added additional data"; the other value is UNREVIEWED — [Go Vulnerability Database docs](https://go.googlesource.com/website/+show/HEAD/_content/doc/security/vuln/database.md)
- An EMNLP 2026 benchmark paper restricted its reachability baseline to Go for exactly this reason: "reachability analysis requires mappings from CVEs to vulnerable functions, and reliable function-level records are available only for Go" (submitted 2026-09-07) — [VEX-Bench, arXiv 2609.08040](https://arxiv.org/abs/2609.08040)

Other sources of vulnerable-symbol data
- OSV-Scanner (11,540 stars, Apache-2.0, last push 2026-11-16) documents call analysis for Go (default, via govulncheck), Rust (experimental) and JAR reachability (experimental, since v2.2.2, package-level rather than symbol matching). Python is listed only as a scanning language, not for call analysis — [OSV-Scanner source scanning docs](https://google.github.io/osv-scanner/usage/scan-source); [google/osv-scanner](https://github.com/google/osv-scanner)
- Endor Labs 2024 Dependency Management Report (vendor; OSV data as of 2024-06-11): "Only 2% of public advisories identify which library functions contain the vulnerability"; 47% of advisories across six ecosystems contain no code-level information at all; 51% reference fix commits; 28% have incorrect or incomplete affected component/version data. Its own function-level database is proprietary — [Endor Labs 2024 report](https://www.endorlabs.com/lp/2024-dependency-management-report)
- Endor Labs documents function-level reachability on direct and transitive dependencies, and extended it to Python, C# and Go (announcement undated in search result) — [Endor reachability docs](https://docs.api.endorlabs.com/scan/sca/reachability-analysis); [Endor announcement](https://www.endorlabs.com/learn/introducing-sca-reachability-analysis-for-python-go-and-c)
- Semgrep Supply Chain uses hand-written "reachability rules" (pattern rules per CVE, proprietary rule set). Vendor claim: reachability analysis for over 80% of critical CVEs back to 2017 and 100% of critical and high severity CVEs since May 2022; the same page says Endor's reachability data dates back to 2018. A third-party comparison notes Semgrep does not scan dependency code, so it determines reachability for direct dependencies only — [Semgrep vs Endor Labs](https://semgrep.dev/docs/faq/comparisons/endor-labs); [Socket comparison](https://socket.dev/blog/comparing-reachability-analysis-providers)
- Socket's glossary states that npm, PyPI and Maven advisories mostly omit function-level data — [Socket glossary](https://socket.dev/glossary/reachability-analysis)
- Patch-diff-derived symbols, academic evidence on quality:
  - Dunlap et al. (DIMVA 2024) warn against the shortcut "that falsely assumes all changed functions in a security patch link are vulnerable", and use open-source LLMs to pair advisories with vulnerable functions (evaluated on Go vulndb data) — [Dunlap et al., DIMVA 2024](https://www.enck.org/pubs/dunlap-dimva24.pdf)
  - "Hidden Amplifiers" (arXiv, July 2026, npm and PyPI prototype): automated patch mining from fix-commit diffs yielded function names for 31 of 45 advisories (69%) at 84% precision — [arXiv 2607.05894](https://arxiv.org/pdf/2607.05894)
  - PyVul (arXiv, 2025-09-04): raw fix-commit-derived function labels were only 40.4% accurate; an LLM-assisted cleansing step raised that to 94.2% (PrimeVul's heuristic reached 70.8%) — [PyVul, arXiv 2509.04260](https://arxiv.org/html/2509.04260v1)
  - VFArchē (arXiv 2506.18050): evaluated on 50 CVEs, of which only 28 had patch links — [arXiv 2506.18050](https://arxiv.org/pdf/2506.18050)
  - A later critique of Eclipse Steady notes that it "obtains vulnerable root methods directly from patch commits", which misses vulnerable methods in commits not marked as patches — [VAScanner, arXiv 2409.02753](https://arxiv.org/pdf/2409.02753)
- SAP project-kb, the open vulnerability knowledge base behind Eclipse Steady (fix-commit mappings, mainly Java): 135 stars, Apache-2.0, last push 2026-05-22 (read 2026-11-16) — [SAP/project-kb](https://github.com/SAP/project-kb)
- Google Vanir (366 stars, BSD-3-Clause, last push 2026-10-22) is a source-code missing-patch detector driven by patch signatures; it is not a PyPI symbol database (repo metadata read 2026-11-16) — [google/vanir](https://github.com/google/vanir)
- OWASP dep-scan (1,406 stars, MIT, last push 2026-11-16) states it "can perform reachability analysis for Java, JavaScript, TypeScript and Python" via atom reachables slicing — [OWASP dep-scan](https://owasp.org/projects/dep-scan)

### Inferences
- Public symbol-level data for PyPI is effectively nonexistent in November 2026. The schema slot exists, but the PyPA `imports` field is populated in 2 records and the GHSA field in none. A tool cannot rely on advisory metadata for Python symbols.
- The 79 pip advisories GitHub cited in April 2022 are not visible in today's public exports. Either the data was never exported, or it was removed; I found no announcement either way.
- Roughly 56 to 64% of PyPI advisories carry a commit or FIX reference, which sets a ceiling on a purely patch-derived symbol set before any filtering. Published precision for naive "every changed function" extraction ranges from 40% (PyVul raw) to 84% (Hidden Amplifiers), so an unfiltered patch-diff approach is a known weak point reviewers will raise.
- A curated, openly licensed PyPI symbol set would itself be a contribution, independent of any reachability labels. Endor's 2% figure and my 0.03% and 0% counts point the same way.
- The Go comparison should be stated carefully: 77% of reviewed reports have symbols, but only 21% of all GO- records do.

### Gaps
- Why GHSA exports contain zero `affected_functions` in 2026, and whether Dependabot's vulnerable-function-calls beta was retired: no source found. The 2022 discussion is the last public statement I located.
- I did not find sizes for the proprietary Endor, Snyk or Semgrep Python symbol databases. Semgrep's coverage claim is across ecosystems, not pip-specific.
- I did not check deps.dev for symbol-level data; no search result indicated it carries any.
- "VFCFinder" was named in the brief; I did not retrieve it and cannot confirm its Python coverage.
- The `rust` ecosystem query against the GitHub API returned no rows (likely a parameter or rate-limit issue), so Rust is not in the 0-count comparison.
- The fix-reference percentages are counts of URL patterns, not verified fix commits.

## 2. Existing labeled benchmarks and datasets for Python CVE reachability

### Takeaway
There is no widely cited, function-level, reachable-and-not-reachable benchmark for Python dependency vulnerabilities; the slot is empty. The closest things are VEX-Bench (EMNLP 2026, 75 cases, 20 of them Python, project-level affected / not-affected labels) and small self-reported tool evaluations of around 30 cases. PyVul and CVEfixes label vulnerable code, not reachability.

### Cited Findings

Python-relevant datasets
- VEX-Bench (Shi et al., arXiv 2609.08040, submitted 2026-09-07, accepted to EMNLP 2026). 75 cases, 67 CVEs, 35 projects: Java 25 cases / 23 CVEs / 10 projects; Go 30 / 24 / 15; **Python 20 cases / 20 CVEs / 10 projects**. Labels: Affected 22 (29.3%), Not Affected 53 (70.7%), with `code_not_reachable` the justification for 38 cases (50.7%). Built from CVE-referencing PRs in the top 100 starred permissively licensed repos, rule-filtered (PR must touch a manifest or lockfile), then manually annotated; 88.3% of initial labels confirmed on review. Labels are project-level status plus a justification category, not vulnerable-function plus call path. Repo MIT-licensed, 14 stars, created 2026-08-27 (read 2026-11-16) — [VEX-Bench](https://arxiv.org/abs/2609.08040); [steven1518/vex-bench](https://github.com/steven1518/vex-bench)
- VEX-Bench states that manual labeling was required because "no reliable automatic signal can serve as ground truth", and describes itself as "the first benchmark for evaluating LLM agents' ability to assess the exploitability of software supply chain vulnerabilities" — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- PyVul (Quan et al., arXiv 2509.04260, 2025-09-04, no venue stated on the page): "the first comprehensive benchmark suite of Python-package vulnerabilities". 1,157 commit-level vulnerabilities across 151 CWEs, 2,082 vulnerable functions after cleansing (8,374 before), 349 packages. Labels by LLM-assisted cleansing with manual sample verification (100% commit-level, 94.2% function-level accuracy). No reachability labels. Repo has no license file, 7 stars, last push 2025-12-11 (read 2026-11-16) — [PyVul](https://arxiv.org/html/2509.04260v1); [billquan/PyVul](https://github.com/billquan/PyVul)
- CVEfixes (PROMISE 2021): automatically collected vulnerability-fix commits across languages; vulnerability-detection data, not reachability. Repo 380 stars, last push 2024-07-30 (read 2026-11-16) — [secureIT-project/CVEfixes](https://github.com/secureIT-project/CVEfixes)
- Jarvis case study (arXiv 2305.05949v5, revised 2024-09-10): 43 Python projects, 276 dependencies; 36 vulnerabilities in 6 dependencies affecting 9 projects; 6 vulnerabilities in one dependency found reachable through 6 manually confirmed call chains in 6 projects. This is an illustration in a call-graph paper, not a released labeled benchmark — [Jarvis](https://arxiv.org/html/2305.05949v5)
- Cross-ecosystem native-library study (Alexopoulos et al., arXiv 2603.18693, v1 2026-03-19, v3 2026-09-12): top 100,000 PyPI packages against 10 native-library CVEs; 39 directly vulnerable packages and 312 transitively affected; no dataset release mentioned on the abstract page. Covers Python-to-native reachability only — [arXiv 2603.18693](https://arxiv.org/abs/2603.18693)
- "A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems" (Mandl et al., arXiv 2604.21111, April 2026; Zenodo DOIs 10.5281/zenodo.19697250 and 10.5281/zenodo.19696658): OSV-derived ground truth of (ecosystem, component, version, vulnerability) tuples for npm, PyPI, Maven, NuGet. Version-matching ground truth only; no reachability — [arXiv 2604.21111](https://arxiv.org/pdf/2604.21111)
- Self-reported open-source tool evaluations: ProveItReachable reports a 30-case labeled benchmark over 26 Python repositories (precision 0.91, recall 0.67). Repo created 2026-10-24, 0 stars, MIT; not peer reviewed. Several similar hobby-scale tools exist (pyvulncheck, reachable-cve, SlateGitOrg/reachable, ca9, reachguard) with no published benchmark found — [ProveItReachable](https://github.com/jegadeesh17/ProveItReachable); [pyvulncheck](https://github.com/ashflamer/pyvulncheck); [reachable-cve](https://pypi.org/project/reachable-cve/); [SlateGitOrg/reachable](https://github.com/SlateGitOrg/reachable); [ca9](https://pypi.org/project/ca9/0.2.0/)
- VulnGym (arXiv 2608.02001): repository-level benchmark for coding agents, 184 advisories and 408 vulnerability entries, tasks include reachability analysis and evidence grounding; not Python-dependency specific — [VulnGym](https://arxiv.org/pdf/2608.02001)

Calibration from other ecosystems
- Zapata et al. (npm, 2018), as summarised by Alfadel et al.: manual function-call analysis of 60 dependent projects found "73.3% of the 60 studied projects were actually safe because they did not make use of the vulnerable functionality" — [Alfadel et al., EMSE 2023](https://diegoeliascosta.github.io/papers/Alfadel_EMSE2023.pdf)
- Ponta, Plate, Sabetta (EMSE 2020, Eclipse Steady): evaluation against OWASP Dependency Check on 300 enterprise applications with 78,165 dependencies in total (average 260 per project). Semantic Scholar shows 130 citations (read 2026-11-16) — [EMSE 2020, DOI 10.1007/s10664-020-09830-x](https://link.springer.com/article/10.1007/s10664-020-09830-x); [Semantic Scholar record](https://www.semanticscholar.org/paper/Detection,-assessment-and-mitigation-of-in-open-Ponta-Plate/728eab7ac5ae7dd624d306ae5e1887f7b10447cc)
- VAScanner (Java, arXiv 2409.02753, published in TSE 2024 per the author's page): on a set of 213 CVEs, Steady detected 95 vulnerable-API cases across 66 projects and 13 CVEs, VAScanner 214 cases across 177 projects and 42 CVEs. Steady is described as the only open-source tool offering method-level forward reachability at that time — [VAScanner](https://arxiv.org/pdf/2409.02753)
- VEX-Bench's Go slice (30 cases) is the size at which an EMNLP paper ran a reachability-tool baseline — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- Pashchenko et al. ("Vulnerable Open Source Dependencies: Counting Those That Matter", the Vuln4Real line): 2,406 Maven components and their usage across 55,191 Java projects; a dependency-level, not function-level, methodology — [arXiv 1808.09753](https://arxiv.org/html/1808.09753)
- Eclipse Steady repo: 549 stars, Apache-2.0, last push 2023-12-04, not archived (read 2026-11-16) — [eclipse-steady/steady](https://github.com/eclipse-steady/steady)

### Inferences
- The "widely cited Python reachability benchmark" slot is empty as of November 2026. VEX-Bench is the nearest neighbour and is two months old; its Python slice is 20 cases with project-level labels.
- Credible sizes in the literature for manually labeled reachability cases are small: 20 to 30 cases per language (VEX-Bench), 60 projects (Zapata), around 100 to 200 detected cases (VAScanner vs Steady). A function-level Python set of 50 to 100 CVE x project pairs with both reachable and not-reachable labels and recorded call paths would be at or above the current norm.
- Differentiators that no existing Python dataset has: (a) the vulnerable symbol per advisory, (b) the call path as evidence for reachable labels, (c) a reason for not-reachable labels, (d) an explicit "unknown / dynamic" class.
- VEX-Bench's label mix (70.7% not affected, 50.7% code-not-reachable) is a useful prior for class balance and a published baseline to compare against.
- A dataset license matters for reuse: VEX-Bench is MIT, PyVul has no license, which limits it.

### Gaps
- "PySecDB" and "VulnPy" were named in the brief; no search result surfaced either, so I cannot confirm that they exist or describe them.
- Eclipse Steady's Python support level was not verified from its docs (the repo has had no push since December 2023).
- Exact reachable / not-reachable counts from Ponta et al. 2020 were not retrievable (Springer redirected to a login page); a search snippet showed "reachable ... in 213 out of" with the denominator cut off.
- CVEfixes' Python share and exact size were not retrieved.
- I did not find any JS or Go dataset with thousands of manually labeled reachability cases; larger numbers in the literature are tool-detected, not hand-labeled.
- Citation counts for PyVul, VEX-Bench and CVEfixes could not be read (Semantic Scholar API rate limited).

## 3. Academic state of the art in Python call graphs and LLM-assisted reachability

### Takeaway
Static Python call-graph tools report near-perfect precision but recall of roughly 60 to 82% on real applications when dependencies are excluded, and much worse when whole-program analysis includes dependencies (Jarvis 0.35 precision / 0.60 recall; PyCG 0.19 / 0.52). LLMs alone underperform PyCG on call-graph micro-benchmarks, and the best LLM agents reach about 80% F1 on project-level exploitability with Python the weakest language.

### Cited Findings

PyCG
- PyCG (Salis et al., ICSE 2021): on its macro-benchmark, precision about 99.2% and recall about 69.9% — [PyCG, arXiv 2103.00587](https://arxiv.org/pdf/2103.00587)
- Maintenance status, read 2026-11-16: `vitsalis/PyCG` is **not archived**, 365 stars, Apache-2.0, last push 2026-11-15. The README says: "PyCG is maintained again. The repository was archived in November 2023. Development restarted in 2026 with a new analysis for Python 3.12 and later." The three most recent commits are all dated 2026-11-15, one day before this check, so the revival is brand new and unproven — [vitsalis/PyCG](https://github.com/vitsalis/PyCG)

Jarvis
- Jarvis (arXiv 2305.05949, v5 revised 2024-09-10). Micro-benchmark (table totals 138 programs; the abstract says 135): PyCG complete 113/138, sound 126/138, TP 317, FP 27, FN 27; Jarvis complete 132/138, sound 134/138, TP 335, FP 7, FN 9 — [Jarvis v5](https://arxiv.org/html/2305.05949v5)
- Jarvis macro-benchmark, 6 applications (bpytop, sqlparse, TextRank4ZH, furl, rich-cli, sshtunnel; whole-program sizes 108k to 515k LOC with 190 to 237 dependent libraries), average precision / recall: application-only edges, PyCG 0.99 / 0.76 vs Jarvis 0.99 / 0.82; application-to-library edges, PyCG 1.00 / 0.61 vs Jarvis 1.00 / 0.66; **whole-program including dependencies, PyCG 0.19 / 0.48 to 0.52 vs Jarvis 0.35 / 0.60** — [Jarvis v5](https://arxiv.org/html/2305.05949v5)
- Jarvis stated limitations: functions stored in lists, tuples and dicts are not tracked (false negatives); functions invoked from dynamically linked libraries (.so modules) are missed; PyCG ran out of memory on 3 of 9 projects in the vulnerability case study — [Jarvis v5](https://arxiv.org/html/2305.05949v5)
- The paper's recall gain over PyCG is quoted as "at least 10%" in v1 and "at least 20%" in later versions; cite the version — [Jarvis v1](https://arxiv.org/pdf/2305.05949v1)
- Jarvis site repo: 19 stars, no license, last push 2026-03-22 (read 2026-11-16) — [pythonJaRvis](https://github.com/pythonJaRvis/pythonJaRvis.github.io)

Other tools
- HeaderGen extends PyCG with return-type resolution for external calls, type inference and flow sensitivity; reported 95.6% precision and 95.3% recall on its real-world (notebook) benchmark, with other versions giving 96.4% / 95.9%. Repo 16 stars, no license, last push 2025-01-30 (read 2026-11-16) — [HeaderGen, arXiv 2301.04419](https://arxiv.org/pdf/2301.04419v3); [HeaderGen repo](https://github.com/secure-software-engineering/HeaderGen)
- Scalpel's call-graph component relies on PyCG. Repo 335 stars, Apache-2.0, last push 2024-03-28 (read 2026-11-16) — [EMSE LLM study](https://link.springer.com/article/10.1007/s10664-025-10704-3); [SMAT-Lab/Scalpel](https://github.com/SMAT-Lab/Scalpel)
- Pyan: `davidfraser/pyan` is archived (710 stars, GPL-2.0); the `Technologicat/pyan` fork is active (463 stars, last push 2026-10-26). code2flow: 4,621 stars, MIT, last push 2025-07-27. All read 2026-11-16 — [davidfraser/pyan](https://github.com/davidfraser/pyan); [Technologicat/pyan](https://github.com/Technologicat/pyan); [code2flow](https://github.com/scottrogowski/code2flow)
- Zhong et al., "A Practical Call Graph Construction Method for Python" (ESEC/FSE 2022) — [DOI 10.1145/3540250.3559077](https://dl.acm.org/doi/10.1145/3540250.3559077)
- "Qualitative and Quantitative Analysis of Callgraph Algorithms for Python" (2021) measures precision and recall of several algorithms against dynamic call graphs — [Bodden group PDF](https://www.bodden.de/pubs/kps+21qualitative.pdf)
- Helm et al., "Total Recall? How Good Are Static Call Graphs Really?" (Software Engineering 2025): unsoundness and imprecision stem from construction differences and specific language features; proposes dynamic baselines from fixed entry points and input corpora because real-world ground truth is hard to obtain — [GI digital library](https://dl.gi.de/items/5a7f869c-f85c-49e8-946f-06c1135f7a73)
- DyPyBench, a benchmark of executable Python projects usable for dynamic call-graph ground truth: 18 stars, MIT, last push 2025-11-12 (read 2026-11-16) — [sola-st/DyPyBench](https://github.com/sola-st/DyPyBench)

LLMs for call graphs
- Venkatesh et al., "An Empirical Study of Large Language Models for Type and Call Graph Analysis in Python and JavaScript" (arXiv 2410.00603v2, July 2025; published in Empirical Software Engineering, 2025; 24 LLMs evaluated). On the PyCG micro-benchmark (126 cases, 599 facts): PyCG complete 84.9%, sound 87.3%, exact matches 95.0%; best LLM (mistral-large-2407) 60.3% / 62.6% / 86.4%; gpt-4o 50.0% / 59.5% / 81.1%. On the flow-sensitive HeaderGen benchmark (122 cases, 357 facts): HeaderGen 90.9% / 91.8% / 91.3%; best LLM 31.1% / 26.2% / 28.5%. Conclusion: static tools "generally outperformed LLMs" — [arXiv 2410.00603v2](https://arxiv.org/html/2410.00603v2); [EMSE version](https://link.springer.com/article/10.1007/s10664-025-10704-3)
- SWARM-CG, the multi-language call-graph benchmarking suite from that study: 11 stars, no license, last push 2026-03-30 (read 2026-11-16) — [SWARM-CG](https://github.com/secure-software-engineering/SWARM-CG)
- InferCG (ACM, 2025/2026): hybrid of a high-recall static candidate set (name and arity matching) with LLM filtering of implausible edges; reports up to 13.9% improvement in average recall and 5.0% in average F1 over PyCG on curated projects and DyPyBench (figures from a search summary; the ACM page returned HTTP 403) — [InferCG, DOI 10.1145/3799990](https://dl.acm.org/doi/10.1145/3799990)

LLM agents for reachability and exploitability triage
- VEX-Bench (EMNLP 2026), nine models across three agent harnesses: GPT-5.5 and Claude Opus 4.6 reach about 80% F1 on binary affected / not-affected; only GPT-5.5 exceeds 70% macro-F1 on the fine-grained justification. Best status recall 87.9% and precision 88.7% are reported in the text. Cost: GPT-5.5 $1.082 per case, Claude Opus 4.6 $0.595, DeepSeek-V4-Pro $0.075 — [VEX-Bench](https://arxiv.org/abs/2609.08040)
- VEX-Bench per-language: averaged over four representative configurations, status F1 is 71.3% on Python vs 81.3% on Go; justification macro-F1 is 56.5% on Python vs 75.5% on Go. "Python is the weakest language" on both — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- VEX-Bench traditional baselines. Full benchmark (n=75): OSV-Scanner coverage 93.3%, accuracy 33.3%, precision 27.4%, recall 77.3%, F1 40.5; Trivy 96.0 / 38.7 / 26.0 / 59.1 / 36.1. Go subset (n=30): OSV detection only accuracy 26.7%, precision 24.1%, recall 100%, F1 38.9; OSV with reachability 46.7 / 28.6 / 85.7 / 42.9; govulncheck coverage 63.3% (needs a successful build, completed 19 of 30), accuracy 36.7, precision 22.2, recall 28.6, F1 25.0 — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- VEX-Bench on why reachability tools fall short: they "determine whether a vulnerable function appears in the call graph, but this does not establish whether the corresponding path is feasible"; 70% of the reachability tools' false positives are cases labeled `code_not_reachable` — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- PyVul detector results (not reachability, but the Python vulnerability-detection baseline): CodeQL verified 10.8% of reported vulnerabilities (23 of 212 complete runs), Bandit 5.3% (10 of 189), PySA 0 with only 54 of 244 runs finishing in an hour; best zero-shot LLM F1 61.8%; fine-tuned GPT-3.5 Turbo F1 71.6% — [PyVul](https://arxiv.org/html/2509.04260v1)

### Inferences
- The number most relevant to dependency reachability is Jarvis's whole-program row, not the headline 99% precision: once dependencies are included, published precision drops to 0.19 to 0.35 and recall to about 0.5 to 0.6. Transitive reachability in Python is unsolved in the literature.
- Published recall ceilings for first-party-only call graphs sit around 0.66 to 0.82 on six applications. A tool that reports `not_reachable` from such a graph has a documented false-negative risk, which supports a three- or four-way verdict with an explicit unknown class.
- Evidence on LLMs is consistent across two independent studies: LLMs alone are worse than static analysis at call-graph construction, while hybrid (static candidates plus LLM filtering) and agentic approaches help. An agent-over-static-index design sits in the hybrid category that InferCG and VEX-Bench results favour.
- Even the Go tools with curated symbols score F1 of 25 to 43 on VEX-Bench, so a Python tool that published honest precision and recall on a labeled set would have little direct competition to be compared against.
- All micro-benchmark numbers are on tiny synthetic programs (126 to 138 cases); macro-benchmarks cover only six applications. Evaluation breadth in this area is thin.

### Gaps
- No published recall figure broken down by dynamic feature (eval, getattr, monkeypatching, decorators, metaclasses) was retrieved; PyCG's per-category micro-benchmark table would have it, but I did not fetch it. The Jarvis page does not discuss eval or getattr.
- Jarvis's peer-reviewed venue was not confirmed from the arXiv page.
- InferCG's absolute precision and recall, authors and venue were not retrievable (403).
- PyCG's revived version has no published evaluation yet; its claims are from a README one day old.
- No 2024 to 2026 paper was found that evaluates an LLM agent specifically on function-level Python dependency reachability with precision and recall; VEX-Bench is project-level.
- AgentSecGraph (arXiv 2610.03014) and FIKA (arXiv 2604.20015) appeared in search results but were not read.

## 4. What fraction of dependency vulnerabilities are actually reachable, and how risky are static false negatives?

### Takeaway
Published estimates cluster between roughly 3% and 30% of flagged vulnerable dependencies being reachable or affected, but Python-specific, peer-reviewed, function-level numbers are scarce and come from small samples. No large-scale study of pure-Python function-level reachability across PyPI dependents was found.

### Cited Findings
- Jarvis case study (Python): 36 vulnerabilities in 6 dependencies across 9 projects; 6 found reachable (about 17%), all in one dependency, via 6 manually confirmed call chains — [Jarvis v5](https://arxiv.org/html/2305.05949v5)
- Cross-ecosystem native-library study (Python packages calling vulnerable native code, 2026): v2 reports only 104 of 3,424 dependent packages reach the vulnerable function, "a 97% reduction in alerts" (about 3%); v1 reported 312 of 3,831 client packages (about 8%). The versions differ, so cite one explicitly — [arXiv 2603.18693v2](https://arxiv.org/html/2603.18693v2); [v1](https://arxiv.org/html/2603.18693v1)
- VEX-Bench (2026, expert-labeled, Python + Java + Go): 22 of 75 cases (29.3%) are truly affected; 38 of 75 (50.7%) are not affected because the code is not reachable; the remainder are not affected for configuration, environment or mitigation reasons — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- Endor Labs 2024 report (vendor, customer sample, seven languages including Python): "Less than 9.5% of vulnerabilities are exploitable at the function level" — [Endor Labs 2024 report](https://www.endorlabs.com/lp/2024-dependency-management-report)
- Zapata et al. (npm, 2018), via Alfadel et al.: 73.3% of 60 studied dependent projects did not use the vulnerable functionality, so about 26.7% did — [Alfadel et al., EMSE 2023](https://diegoeliascosta.github.io/papers/Alfadel_EMSE2023.pdf)
- Alfadel et al. (EMSE 2023), PyPI: 1,396 vulnerability reports affecting 698 packages and 30,915 package versions. The study is package and version level; it cites function-level work as related, and does not itself measure function reachability — [Alfadel et al., EMSE 2023](https://diegoeliascosta.github.io/papers/Alfadel_EMSE2023.pdf)
- PyPitfall (arXiv 2507.18075): dependency metadata of 378,573 PyPI packages; 4,655 explicitly require a vulnerable version. Metadata-level, no reachability — [PyPitfall](https://arxiv.org/pdf/2507.18075)
- University of Waterloo thesis on transitive exposure in PyPI: naive dependency-graph reachability finds 1.47x as many exposure windows and overstates total exposure time by 43% compared with resolution-based analysis. Package-level — [Waterloo thesis presentation](https://cs.uwaterloo.ca/events/masters-thesis-presentation-se-an-empirical-study-of-transitive-vulnerability-exposure-in-pypi)
- False-negative risk, published evidence: static call-graph recall of 0.61 to 0.82 on application edges and 0.48 to 0.60 whole-program (Jarvis and PyCG) — [Jarvis v5](https://arxiv.org/html/2305.05949v5)
- False-negative risk in a deployed tool: govulncheck's recall on VEX-Bench's Go subset was 28.6% (partly because it completed only 19 of 30 cases); OSV-Scanner with reachability reached 85.7% recall, down from 100% for detection alone — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)
- Reachable does not mean exploitable: VEX-Bench notes that a function appearing in the call graph "does not establish whether the corresponding path is feasible or whether its branch conditions can actually trigger the vulnerable behavior" — [VEX-Bench PDF](https://arxiv.org/pdf/2609.08040)

### Inferences
- A defensible summary range is "roughly 3 to 30% reachable or affected, depending on ecosystem, sample and definition", with the Python-specific points being 17% (n=36, Jarvis), 3 to 8% (native-library CVEs only) and a mixed-language 29% (VEX-Bench).
- The only large-N figure (9.5%) is a vendor number without a published method, so it should be cited as such.
- A pure-Python, function-level reachability rate measured on a public labeled set does not appear to exist; publishing one would fill a gap that is easy to state in a paper's introduction.
- False negatives are the less-studied side: every source reports alert reduction, few report what was wrongly suppressed. VEX-Bench's 100% to 85.7% recall drop for OSV reachability is the clearest published example.

### Gaps
- No peer-reviewed, large-scale study measuring what share of PyPI dependents call the vulnerable function of a pure-Python advisory was found.
- Ponta et al.'s reachable-share numbers for Java were not retrievable.
- No study quantifying false negatives of static reachability specifically caused by Python dynamic features (reflection, monkeypatching, plugin loading) was found.
- SōjiTantei (npm function-call reachability, arXiv 2109.08931) surfaced in search but was not read.

## 5. Making a dataset citable, and whether a short arXiv paper helps

### Takeaway
The standard recipe is a CITATION.cff in the repo, a Zenodo-archived release with a version DOI and a concept DOI, an explicit data license, a datasheet, and a paper to cite; MSR's Data and Tool Showcase track is the natural peer-reviewed home. Evidence that arXiv posting raises citations is correlational (about 20% or about 20 extra citations in two 2024 analyses); no study specific to security tools was found.

### Cited Findings
- GitHub reads a `CITATION.cff` file and shows a "Cite this repository" prompt — [GitHub Docs: About CITATION files](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-citation-files)
- The Citation File Format covers both software and datasets in a plain-text, machine-readable file — [citation-file-format](https://github.com/citation-file-format/citation-file-format); [CFF site](https://citation-file-format.github.io/)
- CITATION.cff only describes how to cite; it does not mint an identifier. A DOI is assigned when a release is archived through a service such as Zenodo, which can read the CFF metadata. Zenodo issues a concept DOI for the project as a whole and version DOIs per release — [CASRAI: DataCite, GitHub, Zenodo](https://casrai.org/news/datacite-github-zenodo-software-citation-stack); [The Turing Way](https://book.the-turing-way.org/communication/citable/citable-cff/)
- Timing wrinkle: a version DOI is issued only after archiving, so the release's own CITATION.cff cannot contain it unless the DOI is reserved first — [A Practical Primer on Software Citation in Research, arXiv 2609.28622](https://arxiv.org/pdf/2609.28622)
- Datasheets for Datasets (Gebru et al., arXiv 1803.09010, 2018; Communications of the ACM 2021) proposes that every dataset be accompanied by a datasheet documenting motivation, composition, collection process and recommended uses — [arXiv 1803.09010](https://arxiv.org/abs/1803.09010v2)
- MSR Data Showcase rules by year: MSR 2021 required archiving on a persistent repository that provides a DOI (Zenodo, Figshare, Archive.org or institutional) by publication at the latest; MSR 2022 recommended Zenodo or Figshare during review. The MSR 2027 Data and Tool Showcase track uses single-anonymous review and excludes "datasets based on poorly documented or untrustworthy collection methods" and "artifacts resulting from the trivial application of existing tools" — [MSR 2021 Data Showcase](https://2021.msrconf.org/track/msr-2021-data-showcase); [MSR 2022 Data Showcase](https://conf.researchr.org/track/msr-2022/msr-2022-data-showcase); [MSR 2027 Data and Tool Showcase](https://2027.msrconf.org/track/msr-2027-data-and-tool-showcase-track)
- Examples of the pattern in this area: the 2026 ground-truth evaluation paper ships two Zenodo DOIs alongside its arXiv preprint; VEX-Bench pairs an arXiv paper with an MIT-licensed GitHub repo; PyVul pairs an arXiv paper with a GitHub repo that has no license — [arXiv 2604.21111](https://arxiv.org/pdf/2604.21111); [vex-bench](https://github.com/steven1518/vex-bench); [PyVul repo](https://github.com/billquan/PyVul)
- Licenses used by the reference data sources: PyPA advisory-database CC-BY-4.0; GitHub advisory-database CC-BY-4.0 (repo metadata read 2026-11-16) — [pypa/advisory-database](https://github.com/pypa/advisory-database); [github/advisory-database](https://github.com/github/advisory-database)
- Citation effect of preprints: a 2024 study of CS and physics papers estimated that early arXiv submission yields an additional 21.1 citations (plus or minus 17.4); a 2024 analysis of about 122,000 publications found a citation advantage of about 20.2% on average for early preprint release; an older study found about 1.1 extra citations per article and little support for a general open-access explanation; a 2018 study cautioned the effect may reflect confounders — [arXiv 2401.11116](https://arxiv.org/pdf/2401.11116); [arXiv 2404.16171](https://arxiv.org/abs/2404.16171v1); [arXiv cs/0603056](https://www.arxiv.org/pdf/cs/0603056); [arXiv 1805.05238](https://arxiv.org/pdf/1805.05238)
- Tool-paper precedent: PyCG's paper is the standard baseline in later Python call-graph work (Jarvis, HeaderGen, the EMSE LLM study and InferCG all compare against it), and its repo has 365 stars; Ponta et al.'s Steady paper has 130 citations on Semantic Scholar (read 2026-11-16) — [EMSE LLM study](https://link.springer.com/article/10.1007/s10664-025-10704-3); [Semantic Scholar: Ponta et al.](https://www.semanticscholar.org/paper/Detection,-assessment-and-mitigation-of-in-open-Ponta-Plate/728eab7ac5ae7dd624d306ae5e1887f7b10447cc)

### Inferences
- A minimal citable package is: tagged release, Zenodo archive (concept DOI in the README and CITATION.cff), CITATION.cff with a `preferred-citation` pointing at the paper, an explicit data license (CC-BY-4.0 matches the upstream advisory sources), and a datasheet describing labeling method and known label noise.
- Tools and datasets in this niche become citable by being the baseline others must compare against (PyCG) or the benchmark others must run (VEX-Bench). A dataset with reproducible labels and a runnable harness is more likely to be cited than a tool description alone.
- An arXiv preprint is cheap and the available evidence, while correlational, points to a positive citation effect. MSR's Data and Tool Showcase is a realistic peer-reviewed target, provided the collection method is documented well enough to pass its "untrustworthy collection methods" exclusion.
- Given VEX-Bench (EMNLP 2026) now exists, a new paper has to position against it: function-level labels with call-path evidence and a Python-only focus are the clear differences.

### Gaps
- No study was found measuring whether short arXiv write-ups for security tools specifically drive citations or adoption; the evidence above is general to CS.
- Citation counts for PyCG, Jarvis, CVEfixes, PyVul and VEX-Bench could not be retrieved (Semantic Scholar API returned HTTP 429), so "well cited" is supported only indirectly for most of them.
- The current MSR 2027 call's DOI and archiving requirements, and its deadline, were not read in full.
- I did not survey how many security dataset repos actually ship a CITATION.cff or datasheet.
