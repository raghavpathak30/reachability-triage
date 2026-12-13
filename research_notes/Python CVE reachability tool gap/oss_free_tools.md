# Free / open-source vulnerability reachability and SCA tools, with a focus on Python (state as of 2026-11-16)

Method note: star counts, licenses, last-push dates and release tags were read from the GitHub REST API on 2026-11-16 (`https://api.github.com/repos/<owner>/<repo>` and `/releases/latest`). Each such fact cites the repository URL. Everything quoted from a README or PyPI page is a **vendor/author claim** unless marked "verified". I ran none of these tools; nothing here is an independent accuracy measurement.

## 1. govulncheck (Go): how it works, why it is the reference point, limits, and the Python equivalent of its symbol database

### Takeaway
govulncheck is trusted because two things exist together: a vulnerability database that the Go Security team curates down to package and symbol level, and a first-party call-graph analysis that reports only vulnerabilities whose symbols your code transitively calls, with a call stack. Python has a published schema slot for the same symbol data (`ecosystem_specific.imports` in the PyPA advisory database) but it is not populated in practice, and that missing data, more than missing call-graph tooling, is the root of the Python gap.

### Cited Findings
- Go's pipeline collects vulnerability data from NVD, the GitHub Advisory Database and Go maintainers; "All reports in the database are reviewed and curated by the Go Security team", who check that "package and symbol information, and version details are accurate". Reports are in OSV format. (Fetched 2026-11-16.) — [go.dev/doc/security/vuln](https://go.dev/doc/security/vuln/)
- govulncheck "analyzes your codebase and only surfaces vulnerabilities that actually affect you, based on which functions in your code are transitively calling vulnerable functions"; the stated goal is "a low-noise, reliable way to find known vulnerabilities". — [go.dev/doc/security/vuln](https://go.dev/doc/security/vuln/)
- Go deliberately publishes no severity labels: "The impact of a vulnerability is rarely universal". — [go.dev/doc/security/vuln](https://go.dev/doc/security/vuln/)
- Modes: source (default), `-mode binary` (symbol table of a compiled binary), `-mode extract`. Output: text, `-json`/`-format json`, `-format sarif`, `-format openvex`. `-show traces` prints the full call stack per finding; default text output shows a call-stack summary. (Fetched 2026-11-16.) — [pkg.go.dev govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
- Documented limitations (summarized from the page's Limitations section): conservative handling of function pointers and interface calls can give false positives or inaccurate stacks; calls via `reflect` are invisible and `unsafe` may cause false negatives; binary mode has no call graph and may report unreachable code; no support for silencing findings; pre-Go-1.18 binaries only get stdlib findings; if symbols cannot be extracted from a binary, all dependency modules are reported. — [pkg.go.dev govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
- Repo `golang/vuln` (a mirror): 536 stars, BSD-3-Clause, last push 2026-10-11. Newest git tag is `v1.9.0`; pkg.go.dev shows v1.9.0 published 2026-10-11. The GitHub "latest release" object is stale (v1.1.4, 2025-01-13), so use tags, not the Releases page. (API read 2026-11-16.) — [github.com/golang/vuln](https://github.com/golang/vuln)
- Example of Go symbol data in OSV, as quoted by a third party: `"ecosystem_specific": {"imports": [{"path": "crypto/tls", "symbols": ["Conn.Handshake", ...]}]}` for GO-2023-1570. — [ashflamer/pyvulncheck README](https://github.com/ashflamer/pyvulncheck)
- **Python equivalent, schema exists:** the PyPA advisory database README says entries "can include details on specific code elements of a package that are vulnerable" via `ecosystem_specific.imports[{attribute, modules}]`. (README read 2026-11-16.) — [github.com/pypa/advisory-database](https://github.com/pypa/advisory-database)
- **Python equivalent, data absent in the one entry I sampled:** `vulns/nltk/PYSEC-2026-97.yaml` has `ecosystem_specific: {}`. (Verified by reading the file 2026-11-16; a single sample.) — [PYSEC-2026-97.yaml](https://github.com/pypa/advisory-database/blob/main/vulns/nltk/PYSEC-2026-97.yaml)
- Third-party claim that this is universal: "No PyPI advisory carries symbol-level data", with GHSA-h5c8-rqwp-cp95 (jinja2, CVE-2024-22195) shown as `"ecosystem_specific": {}`; the repo says it carries a test asserting the emptiness. Author claim, not verified by me across the corpus. — [ashflamer/pyvulncheck README](https://github.com/ashflamer/pyvulncheck)
- `pypa/advisory-database`: 380 stars, CC-BY-4.0, last push 2026-11-14. — [github.com/pypa/advisory-database](https://github.com/pypa/advisory-database)
- OSV schema issue #127 "Unified field for describing affected functions" was opened 2023-03-28 and is still open with 9 comments (API read 2026-11-16). — [ossf/osv-schema#127](https://github.com/ossf/osv-schema/issues/127)
- GitHub said in 2022 that for its Python feature "Vulnerable functions are curated as part of GitHub's publishing process" for the Advisory Database. — [GitHub changelog 2022-04-14](https://github.blog/changelog/2022-04-14-dependabot-alerts-show-vulnerable-function-calls-python-beta)

### Inferences
- The trust in govulncheck comes from first-party ownership of both halves (database and analyzer), human review of symbols, published limitations, and call-stack evidence. A Python tool can copy the last two cheaply; the curated symbol database is the expensive part.
- Every serious 2026 Python hobby project found below independently rebuilds a symbol map (hand-curated YAML, or mined from fix commits). That is strong indirect evidence that no usable public Python symbol dataset exists.

### Gaps
- I did not measure what fraction of PYSEC/GHSA PyPI entries have non-empty `ecosystem_specific.imports`. A GitHub code search for the string returned 785 files in `pypa/advisory-database`, but that matches empty `{}` values too, so it proves nothing. This number is worth computing from a database clone.
- Whether GitHub's curated Python vulnerable-function data (the 2022 feature) was ever published in the public advisory database: a code search for `vulnerable_functions` plus PyPI in `github/advisory-database` returned 0 hits, but code search is not exhaustive. Unconfirmed.
- I could not quote govulncheck's Limitations section verbatim (the fetch tool summarized it).

## 2. OSV-Scanner (Google): version, features, Python call analysis

### Takeaway
OSV-Scanner v2.7.1 (2026-11-09) has call analysis for Go (on by default, via govulncheck) and Rust (experimental), with Java JAR reachability in its SCALIBR library; it has **no function-level Python reachability**. The only Python work is a coarse, import-level, poetry.lock-only prototype merged in February 2026, and the Python call-graph issue has sat open since September 2025 with no human reply.

### Cited Findings
- `google/osv-scanner`: 11,540 stars, Apache-2.0, latest release v2.7.1 published 2026-11-09, last push 2026-11-16. — [github.com/google/osv-scanner](https://github.com/google/osv-scanner)
- Docs (repo `docs/scan-source.md`, read 2026-11-16): "Call stack analysis can be performed on some languages to check if the vulnerable code is actually being executed... If the code is not being executed, these vulnerabilities will be marked as unexecuted." `--call-analysis=all` enables all languages; Go is on by default and can be disabled with `--no-call-analysis=go`. Only Go and Rust sections exist; Rust is labelled Experimental and compiles the code, which "may execute arbitrary code" via `build.rs`. Python is not mentioned. — [docs/scan-source.md](https://github.com/google/osv-scanner/blob/main/docs/scan-source.md)
- The SCALIBR library's `enricher/reachability/` directory contains `go`, `java`, `rust` and no Python subdirectory (API directory listing, 2026-11-16). `google/osv-scalibr`: 661 stars, Apache-2.0, latest release v0.5.3 (2026-09-22). — [github.com/google/osv-scalibr](https://github.com/google/osv-scalibr/tree/main/enricher/reachability)
- Original tracking issue #476 "Call graph analysis" (opened 2023-08-11, now closed) had Go, Rust, Java checked and Python unchecked, with the note "possibly using PyCG". — [osv-scanner#476](https://github.com/google/osv-scanner/issues/476)
- Issue #2225 "Python Call graph analysis" opened 2025-09-09 by maintainer another-rex, label `enhancement`, still open; the only comment is the stale bot (2025-11-08). — [osv-scanner#2225](https://github.com/google/osv-scanner/issues/2225)
- Issue #2540 "Python reachability" (opened 2026-02-20, open, 0 comments): "Support coarse reachability analysis for Python" by extracting dependencies, going "through Python source code for import statements", and outputting "whether dependencies are reachable or not". TODOs: "Evaluate the current reachability algorithm", "Migrate it to OSV-Scalibr as a plugin", "Find alternative for regular expressions". — [osv-scanner#2540](https://github.com/google/osv-scanner/issues/2540)
- PR #2131 "Add the main file for determine package reachability level of Python project" merged 2026-02-20; body says it covers "imported Python libraries defined in poetry.lock file" and is "part of the under developing project". — [osv-scanner PR #2131](https://github.com/google/osv-scanner/pull/2131)
- Recent release notes (v2.5.1 to v2.7.1, Aug to Nov 2026) list extractor, output and config changes and no Python reachability feature. v2.7.0 adds `--x-` aliases and deprecates `--experimental-` flags. — [osv-scanner releases](https://github.com/google/osv-scanner/releases)
- A third-party blog (2026-07-23) states v2 enables Go call analysis by default, Rust experimentally, and experimental JAR reachability since v2.2.2. Secondary source; consistent with the SCALIBR directory listing. — [oneuptime.com](https://oneuptime.com/blog/post/2026-07-23-osv-scanner-call-analysis/view)
- OSV-Scanner v2 (announced March 2025) added guided remediation and container scanning; see Google's announcement. I did not re-read it this session for ecosystem details. — [Google security blog](https://security.googleblog.com/2025/03/announcing-osv-scanner-v2-vulnerability.html)

### Inferences
- Google's Python direction, as far as public artifacts show, is package-import-level ("coarse") reachability, not symbol-level. Without symbol data in PyPI advisories, OSV-Scanner has nothing to match call edges against, which probably explains the stall.
- If Google ships Python reachability in 2027, the likely form is "is this package imported", which would not occupy the function-level, evidence-carrying niche.

### Gaps
- I could not find where PR #2131's code lives today or whether it is exposed through any CLI flag (a code search for obvious names returned 0). Its user-facing status is unknown.
- Guided remediation's current Python support was not checked.
- The official docs site page I tried returned 404; the repo copy of the docs was used instead.

## 3. pip-audit (PyPA / Trail of Bits)

### Takeaway
pip-audit is a maintained version-range matcher and nothing more: no reachability of any kind, and its issue tracker contains zero issues or PRs mentioning reachability, call graphs or vulnerable functions. It does not emit SARIF (requested since 2021, still open).

### Cited Findings
- `pypa/pip-audit`: 1,404 stars, Apache-2.0, latest release v2.10.1 (2026-06-10), last push 2026-11-11. Description: "Audits Python environments, requirements files and dependency trees for known security vulnerabilities, and can automatically fix them". — [github.com/pypa/pip-audit](https://github.com/pypa/pip-audit)
- Output formats per README help text: columns (default), `json`, `cyclonedx-json`, `cyclonedx-xml`, `markdown`. No SARIF. (README read 2026-11-16.) — [pip-audit README](https://github.com/pypa/pip-audit#readme)
- Issue #206 "Feature: output in SARIF format" opened 2021-12-18, still open, 14 comments. — [pip-audit#206](https://github.com/pypa/pip-audit/issues/206)
- Official GitHub Action exists: `pypa/gh-action-pip-audit` (README pins `@v1.1.0`). — [pip-audit README](https://github.com/pypa/pip-audit#readme)
- Issue/PR search of the repo on 2026-11-16: `reachability` 0 results, `"call graph"` 0 results, `"vulnerable function"` 0 results. (A looser OR query matched one unrelated PR, #1084, on read timeouts.) — [search: reachability](https://github.com/pypa/pip-audit/issues?q=reachability), [search: "call graph"](https://github.com/pypa/pip-audit/issues?q=%22call+graph%22)

### Inferences
- The absence of even a feature request suggests pip-audit's maintainers and users treat reachability as out of scope, so pip-audit is a natural upstream (its JSON output) for a reachability tool, not a competitor.

### Gaps
- GitHub Discussions were not searched (the API query covered issues and PRs only).

## 4. Other free/OSS options that touch Python

### Takeaway
Among established tools, only OWASP dep-scan claims Python reachability, and its documented default verdict is package-level; Trivy, Grype, Safety and Bandit do none. GitHub's Dependabot "vulnerable function calls" Python beta (2022) appears to have been quietly withdrawn, and GitHub's current reachability preview covers JavaScript/TypeScript only.

### Cited Findings

**OWASP dep-scan + atom**
- `owasp-dep-scan/dep-scan`: 1,405 stars, MIT, latest release v6.3.2 (2026-11-12), last push 2026-11-16. — [github.com/owasp-dep-scan/dep-scan](https://github.com/owasp-dep-scan/dep-scan)
- README reachability matrix lists Python under the `atom` engine with default analyzer `FrameworkReachability`; "Reachability is on by default". Verdict wording: "A vulnerable package whose code is actually on an executed path is marked **Reachable**, while a package that is merely declared in the BOM but never called is not." (Vendor claim; README read 2026-11-16.) — [dep-scan README](https://github.com/owasp-dep-scan/dep-scan#readme)
- README also claims "Detailed data flows to identify both reachable and non-reachable paths" and an `--explain` flag; `SemanticReachability` adds endpoint/service attribution. Outputs: VDR (CycloneDX) and CSAF 2.0/2.1 VEX; SARIF is not mentioned. — [dep-scan README](https://github.com/owasp-dep-scan/dep-scan#readme)
- atom "builds a language-agnostic intermediate representation and performs static slicing" for JVM, JS/TS, Python and PHP. `AppThreat/atom`: 104 stars, MIT, latest release v4.0.2 (2026-11-13). — [github.com/AppThreat/atom](https://github.com/AppThreat/atom)
- Per-language guide for Python exists but was not read. — [depscan docs](https://depscan.readthedocs.io/languages/jvm-js-python-php-reachability)

**Dependabot "vulnerable function calls" (Python)**
- Launched 2022-04-14 as "Python Beta": alerts got a "vulnerable call" label and code snippet, filter `has:vulnerable-calls`, for public repos and GHAS repos; other ecosystems were to follow "after beta testing with Python". The page carries no later update or deprecation note. — [GitHub changelog 2022-04-14](https://github.blog/changelog/2022-04-14-dependabot-alerts-show-vulnerable-function-calls-python-beta)
- A community thread reports it stayed Python-only with no roadmap entry to leave beta or add languages. — [community discussion #116504](https://github.com/orgs/community/discussions/116504)
- A Copilot-authored PR to `github/docs` (opened 2026-09-11, closed, not merged in that public repo) states: "The `has:vulnerable-calls` Dependabot alerts filter is no longer supported, but the overview dashboard filter reference still documents it", and says a sweep found that row was "the only current occurrence" of vulnerable-calls in the docs. — [github/docs PR #45849](https://github.com/github/docs/pull/45849)
- The current "About Dependabot alerts" page (fetched 2026-11-16) does not mention vulnerable function calls at all. It instead describes reachability analysis "identifying whether your application can reach vulnerable dependency code" for JavaScript (npm, pnpm, Yarn) and TypeScript, in public preview. Python is not listed. — [docs.github.com about Dependabot alerts](https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts)
- Web searches on 2026-11-16 found no changelog entry formally announcing removal of the Python feature. One search summary said older or Enterprise Server docs still list vulnerable calls as a prioritization signal; I did not verify which versions. — [GitHub changelog, Dependabot label](https://github.blog/changelog/label/dependabot)

**Trivy, Grype, Safety, Bandit, Semgrep, Vulnhuntr, vet**
- `aquasecurity/trivy`: 39,403 stars, Apache-2.0, latest v0.76.2 (2026-11-05). Issue search for "reachability" in titles: 0 results (2026-11-16). — [github.com/aquasecurity/trivy](https://github.com/aquasecurity/trivy)
- `anchore/grype`: 13,269 stars, Apache-2.0, latest v0.121.3 (2026-11-09). The only reachability-titled issue is #2960, "lightweight reachability analysis to reduce Golang false positives" (opened 2025-09-27, closed, 7 comments); nothing for Python. — [grype#2960](https://github.com/anchore/grype/issues/2960)
- `pyupio/safety`: 2,000 stars, latest release 3.8.1 (2026-05-29). The GitHub API reports no detected license; the repo has a `LICENSES/` directory containing `Apache-2.0.txt` and `MIT.txt`. Issue search for "reachability": 0 results. — [github.com/pyupio/safety](https://github.com/pyupio/safety)
- `PyCQA/bandit`: 8,390 stars, Apache-2.0, latest 1.9.4 (2026-02-25). It finds "common security issues in Python code" (first-party SAST), not dependency CVEs. — [github.com/PyCQA/bandit](https://github.com/PyCQA/bandit)
- `semgrep/semgrep` (the OSS engine): 17,723 stars, LGPL-2.1, latest v1.185.0 (2026-11-10). An issue titled "Supply Chain Reachability Analysis" was opened 2025-12-10 and has 0 comments (open). I did not read its body. — [semgrep#11365](https://github.com/semgrep/semgrep/issues/11365)
- `protectai/vulnhuntr`: 2,820 stars, AGPL-3.0, no GitHub releases, last commit 2025-02-06 (about 21 months stale as of 2026-11-16). README: "Only Python codebases are supported", a fixed list of vulnerability classes, requires Python 3.10 because of Jedi bugs, uses Claude/GPT/Ollama. It hunts new bugs in first-party code ("Zero shot vulnerability discovery"), not known-CVE reachability. — [github.com/protectai/vulnhuntr](https://github.com/protectai/vulnhuntr)
- `safedep/vet`: 1,127 stars, Apache-2.0, latest v1.20.0 (2026-10-07); described as protection "against malicious open source packages". Reachability features not checked. — [github.com/safedep/vet](https://github.com/safedep/vet)
- `vitsalis/PyCG` (call-graph generator several tools build on): 365 stars, Apache-2.0, no releases. The API showed a push on 2026-11-15, which I did not investigate; older knowledge that the project was archived is contradicted by `archived: false` today. — [github.com/vitsalis/PyCG](https://github.com/vitsalis/PyCG)
- `eclipse-steady/steady` (Java, the classic OSS code-centric reachability tool): 549 stars, Apache-2.0, last release 3.2.5 (2022-09-20), last push 2023-12-04. Not Python. — [github.com/eclipse-steady/steady](https://github.com/eclipse-steady/steady)

### Inferences
- dep-scan is the only established OSS project a reviewer could cite as "already does Python reachability". Its README wording describes a package being on a path, so by its own description the unit of the verdict is the package (purl), with data-flow slices as supporting evidence. Whether it matches advisory-specific functions for Python is not established by anything I read.
- GitHub's retreat from the Python vulnerable-calls beta, and its relaunch of reachability for JS/TS only, means the largest free distribution channel currently offers Python users nothing in this area.

### Gaps
- Not researched this session: CodeQL-based reachability for dependency CVEs, Snyk's free tier, and Semgrep's free-tier Supply Chain limits. No findings to report; treat as open.
- Trivy and Grype: I only searched issue titles. Absence of a Python reachability feature in their docs was not separately confirmed.
- dep-scan's Python guide, its handling of unknown/undetermined cases, and any independent evaluation of atom's Python precision were not read.
- No Hacker News or Reddit threads were retrieved.

## 5. Newer (2026) open-source Python CVE reachability projects

### Takeaway
There was a visible burst of small Python function-level reachability projects in 2026, several with exactly the "call path + three-state verdict + VEX/SARIF" framing. All are tiny (0 to 12 stars), mostly single-author and weeks to months old; `ca9` is the only one with sustained releases, and it is import-level by default.

### Cited Findings
Star counts and dates from the GitHub API on 2026-11-16. All capability statements are author claims from READMEs or PyPI pages.

| Project | Stars / license / activity | Granularity | Symbol data source | Call path shown | Unknown verdict | Outputs | Offline |
|---|---|---|---|---|---|---|---|
| [duriantaco/ca9](https://github.com/duriantaco/ca9) ([PyPI](https://pypi.org/project/ca9/)) | 9 / MPL-2.0 / created 2026-02-28, v0.9.0 on 2026-11-10, pushed 2026-11-16 | Package import-level by default ("AST import tracing"); function-level only via "vulnerable API rules" plus coverage.py data | Rules and curated maps; OSV for advisories | Optional (`--trace-paths`) | Yes, `INCONCLUSIVE` | table, JSON, SARIF, OpenVEX, Markdown, HTML | `--offline` uses cached OSV |
| [reachable-cve](https://pypi.org/project/reachable-cve/) | PyPI 0.3.0 (2026-06-25), MIT; listed repo `adi-bmsce/reachable-cve` returned 404 on 2026-11-16 | Function-level, name-based (tree-sitter + NetworkX BFS) | "hand-curated" `symbol_map.yml`, Django plus "about 15 other packages" | Yes (`--explain`, JSON `path`) | No; BLOCK/WARN/PASS score | text, Markdown, JSON; SARIF "planned" | Cache only; scans query OSV/EPSS/KEV |
| [Krishita17/reachvex](https://github.com/Krishita17/reachvex) | 2 / MIT / created and last pushed 2026-10-01 | Function-level, whole-program graph over user and dependency code | Mined from fix commits plus `symboldb/curated.json` | Yes | Yes, `UNKNOWN` "first-class" | OpenVEX, CycloneDX VEX | "Runs fully offline from committed snapshots" |
| [ashflamer/pyvulncheck](https://github.com/ashflamer/pyvulncheck) | 1 / MIT / created and last pushed 2026-10-04 | Function-level, stdlib `ast` | Fix-commit hunk headers plus a curated dataset | Yes | Partly: `POSSIBLE` when receiver unresolved | text, SARIF | `--offline` cache only |
| [prathamesh-git9/reachable](https://github.com/prathamesh-git9/reachable) | 0 / MIT / last pushed 2026-08-06 | Function-level AST call graph | Advisory fixtures supplied to the tool | Yes | Yes, `UNKNOWN` | JSON, OpenVEX, SARIF 2.1.0 | Local fixtures |
| [SlateGitOrg/reachable](https://github.com/SlateGitOrg/reachable) | 0 / MIT / created 2026-09-11, 4 commits | Function-level, stdlib `ast`, BFS from declared entry points | User supplies advisory objects with a symbol; "no OSV client, lockfile parser or command-line scanner yet" | Yes | Yes, `indeterminate` | SARIF 2.1.0 | No network code described |
| [reachguard](https://pypi.org/project/reachguard/) ([repo](https://github.com/chaitanyabhujbal912006-afk/reachguard)) | 0 / MIT / PyPI 1.0.2 (2026-09-28) | Function-level via PyCG call graph | OSV; a search summary quoted its `unknown` status as used when "advisory function details are sparse" | Not confirmed | Yes (reachable / unknown / unreachable per search summary) | Not confirmed | Claims "local-first" |
| [AshayK003/sbom-prune](https://github.com/AshayK003/sbom-prune) | 0 / MIT / pushed 2026-09-23 | Module/import-level (`reachable`, `imported-unused`, `unimported`) | None needed | No | No | Not checked | Not checked |
| [grgalex/pyxray](https://github.com/grgalex/pyxray) | 6 / AGPL-3.0 / pushed 2026-07-08 | Cross-language (Python to native extension) call graphs; research artifact | Per paper | Not checked | Not checked | Not checked | Not checked |

- ca9 states "ca9 treats a false `UNREACHABLE` as the dangerous mistake" and that its historical noise figures (DRF 37 CVEs / 7 unreachable; a Flask demo 61 / 36) "predate the stricter coverage-scope rules". — [PyPI ca9](https://pypi.org/project/ca9/)
- reachable-cve advertises cutting "Snyk/Dependabot noise by ~80%" but its own PyGoat run shows 100 of 167 advisories reachable in v0.3.0, and it says "Larger labeled corpora are needed before real-world precision/recall figures can be published." — [PyPI reachable-cve](https://pypi.org/project/reachable-cve/)
- reachvex reports that on its four self-written example apps "only 13 of 93 raw alerts (14%) have a proven call path", 9 are downgraded, and the rest are UNKNOWN; it states NOT_REACHABLE is "a downgrade, never a dismissal". — [reachvex README](https://github.com/Krishita17/reachvex)
- pyvulncheck's core idea: "The function the maintainer patched *is* the vulnerable function", recovered from the fix commit's hunk header. — [pyvulncheck README](https://github.com/ashflamer/pyvulncheck)
- sbom-prune describes the official attempt as "experimental, poetry.lock-only, written in Go, and parses Python with regexes" and claims "No Python-native tool maps version matches to module-level reachability with measured precision." — [sbom-prune README](https://github.com/AshayK003/sbom-prune)
- Near-identical descriptions appear on at least three repos named `reachable` (SlateGitOrg, sakshirkumar, AkashDeore15): "CVE triage ... returning reachable, not-reachable or indeterminate and never a silent 'safe'". — [GitHub search](https://github.com/search?q=vulnerable+function+reachability+python&type=repositories)
- LLM/agent-flavoured entries, all 0 to 3 stars: `ShrijanSanidhya/Agent_403` ("call-path proof, OpenVEX output... Powered by a local open model"), `rahulsurwade08/checkexploit` (runs "the real exploit against your actual code inside an isolated sandbox", Python and Node), `singhalkapil/cve-triage-agent` (AST reachability plus sandboxed pytest), `fedius01/cve-triage` (an agent skill emitting CycloneDX/OpenVEX), `anubhavmohandas/SAGE`. — [GitHub search](https://github.com/search?q=python+reachability+CVE&type=repositories)
- Academic: "Cross-Ecosystem Vulnerability Analysis for Python Applications" (arXiv 2603.18693, March 2026) stitches Python and native-binary call graphs; a search summary reports 10 native-library CVEs studied across the top 100,000 PyPI packages, with 39 directly and 312 transitively affected packages. Figures come from the search summary; I did not read the paper. — [arXiv 2603.18693](https://arxiv.org/abs/2603.18693)
- A commercial vendor's demo repo for Python "Precomputed Reachability" exists (`dc-larsen/socket-reachability-python-v2`, 0 stars); out of scope here. — [GitHub](https://github.com/dc-larsen/socket-reachability-python-v2)

### Inferences
- The cluster of same-named, same-worded `reachable` repos created between July and October 2026 looks like a shared assignment, course or take-home prompt, not independent market entries. That is a guess from the duplicated wording; nothing confirms it.
- The idea is no longer novel as a concept: call path evidence, a three-state verdict, OpenVEX/SARIF output and fix-commit symbol mining each already appear in at least one public repo. What none of them has is adoption, a large reviewed symbol dataset, or an evaluation on real third-party code.

### Gaps
- reachguard's PyPI page failed to render in the fetch tool; its details come from the PyPI JSON description (first 2,500 characters) and a search summary. Output formats and path evidence are unconfirmed.
- I read READMEs only. None of these tools was installed or run, so every capability above is unverified.
- Download counts (PyPI stats) were not collected, so "adoption" rests on stars alone.
- GitHub search is noisy and capped; other small projects certainly exist.

## 6. Honest size of the gap

### Takeaway
No established, adopted, free tool gives Python developers function-level, evidence-carrying CVE reachability as of November 2026: the big scanners do none, Google's Python effort is import-level and stalled, GitHub withdrew its Python beta, and dep-scan's documented verdict is package-level. The gap is real at the level of "something people actually use", but it is not empty at the level of ideas: roughly ten tiny 2026 projects claim the same feature list, so a new entrant cannot claim to be first, only to be the first that is credible.

### Cited Findings
- Adoption contrast (2026-11-16): Trivy 39,403 stars, Grype 13,269, OSV-Scanner 11,540, pip-audit 1,404, dep-scan 1,405, versus 0 to 12 stars for every Python function-level reachability project found. — [trivy](https://github.com/aquasecurity/trivy), [grype](https://github.com/anchore/grype), [osv-scanner](https://github.com/google/osv-scanner), [pip-audit](https://github.com/pypa/pip-audit), [dep-scan](https://github.com/owasp-dep-scan/dep-scan), [ca9](https://github.com/duriantaco/ca9)
- OSV-Scanner's Python call-graph issue has been open since 2025-09-09 with no maintainer follow-up. — [osv-scanner#2225](https://github.com/google/osv-scanner/issues/2225)
- GitHub's current reachability preview lists JavaScript and TypeScript only. — [docs.github.com](https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts)
- The unified affected-functions field for OSV has been an open proposal since 2023-03-28. — [ossf/osv-schema#127](https://github.com/ossf/osv-schema/issues/127)
- Small projects themselves disclaim accuracy: SlateGitOrg/reachable says its 8-advisory fixture "demonstrates the behaviour rather than measuring accuracy on real-world code"; reachable-cve says larger labeled corpora are needed. — [SlateGitOrg/reachable](https://github.com/SlateGitOrg/reachable), [PyPI reachable-cve](https://pypi.org/project/reachable-cve/)

### Inferences
- Scoring the niche "free + open-source + Python + function-level + call-path evidence + explicit unknown + offline": reachvex and prathamesh-git9/reachable claim all seven on paper; pyvulncheck and SlateGitOrg/reachable claim most. None has users, a release cadence, or third-party validation. ca9 has cadence but is import-level by default.
- The defensible differentiators left for a new tool are therefore not features but proof: (a) a reviewed, versioned CVE-to-symbol dataset for PyPI with provenance per entry, (b) a published evaluation on real open-source applications with labeled ground truth, including a false-`not_reachable` count, and (c) honest handling of dynamic dispatch. The feature checklist alone is already matched by hobby repos.
- The biggest external risks to the gap are a Google decision to finish #2225 inside OSV-Scanner, GitHub extending its JS/TS reachability preview to Python, or dep-scan documenting symbol-level Python matching. None shows public movement today.
- The strategic bottleneck is data, not analysis: whoever publishes a trusted Python symbol dataset (ideally upstreamed into `pypa/advisory-database`'s existing `ecosystem_specific.imports` field) defines the category, the way vuln.go.dev did for Go.

### Gaps
- No independent benchmark compares any of these tools on Python; I found no third-party 2025 to 2026 comparison post covering OSS Python reachability specifically.
- Commercial vendors' free tiers (Semgrep, Snyk, Endor, Socket/Coana) were left to the other researcher and may narrow the "free" part of the gap even if not the "open-source" part.
- dep-scan's real Python behaviour is the single most important unverified item: if its atom slices do match advisory-specific functions, it partly occupies the niche with 1,405 stars and OWASP backing.
