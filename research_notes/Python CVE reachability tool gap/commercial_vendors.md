# Commercial vulnerability-reachability / SCA vendors and how they handle Python (state as of November 2026)

Research notes compiled 2026-11-16. All URLs were retrieved on that date unless a different date is given.
Labels used below: **[VENDOR DOC]** = vendor's own documentation (authoritative on what the product does, not on accuracy);
**[VENDOR MARKETING]** = vendor blog, press release or product page claim, not independently verified;
**[INDEPENDENT]** = analyst, academic or third-party source; **[SECONDARY]** = aggregator or press coverage restating a primary source.

Method caveat for the report writer: page contents were read through a fetch tool that summarises pages. Short quoted
phrases are as returned by that tool; treat them as close to verbatim but re-check the exact wording against the URL before
printing any of them as a direct quotation. Three Socket pages (socket.dev/pricing, socket.dev/blog/comparing-reachability-analysis-providers,
socket.dev/blog/the-coana-approach-to-reachability-analysis) returned HTTP 403 and were NOT read; anything about them below comes
from search snippets only and is flagged.

---

## 1. Semgrep Supply Chain: mechanism, Python coverage, pricing and free tier, rule openness, accuracy claims

### Takeaway
Semgrep's reachability is not a call graph: it is one hand-written Semgrep rule per advisory (vulnerable version range + a code pattern, with dataflow), written by Semgrep's own research team, covering critical and high severity CVEs only, and analysing first-party code only (no reachability inside transitive dependencies). Reachability is listed in the free tier (10 contributors / 10 repos, account required), but the rules are under a proprietary Semgrep Rules License and the "all critical/high since 2017" coverage statement is scoped to paying customers.

### Cited Findings
- **Mechanism [VENDOR DOC].** Rules specify the vulnerable dependency versions, the vulnerable code pattern, and the severity; "Semgrep Supply Chain requires both a vulnerable version and a matching pattern for reachability." Rules are written by Semgrep from advisories ingested from GitHub Security Advisories, Electron release notes and OSV. — [Semgrep Supply Chain overview](https://docs.semgrep.dev/semgrep-supply-chain/overview)
- **Rule-based, not "is the function called" [VENDOR DOC, comparative marketing].** "Semgrep doesn't just identify a vulnerability as reachable when a vulnerable function is called"; it also considers how the call is made and what data flows in; "when a rule is written, all possible permutations of the vulnerability are encapsulated in the rule." The page shows a real Python rule (ID `ssc-a462c702-1797-4f92-a577-2232cc25ab08`) for CVE-2024-0818 in `paddlepaddle` (<=2.6.0), `sca-kind: reachable`, matching `paddle.dataset.common.download(...)` and `_check_exists_and_download(...)`. — [Semgrep FAQ: comparison with Endor Labs](https://docs.semgrep.dev/faq/comparisons/endor-labs.md)
- **Severity coverage [VENDOR DOC].** "Semgrep writes rules for all critical and high CVE severity levels for GA languages." Lower severities are not stated as covered. For non-GA languages there are no reachability rules and findings are version-match only. — [Semgrep Supply Chain overview](https://docs.semgrep.dev/semgrep-supply-chain/overview)
- **Historical coverage, two inconsistent vendor statements [VENDOR DOC].** (a) "For customers with an active paid subscription", reachability "covers all critical and high severity CVEs" from supported sources starting in 2017, across all supported languages. — [Supply Chain feature support](https://docs.semgrep.dev/semgrep-supply-chain/sca-feature-support). (b) "Semgrep has reachability analysis for over 80% of critical CVEs dating back to 2017" and "100% of critical and high severity CVEs dating back to May 2022." — [Semgrep FAQ: comparison with Endor Labs](https://docs.semgrep.dev/faq/comparisons/endor-labs.md). The two pages do not agree on the 2017 to May 2022 window.
- **Python support [VENDOR DOC].** Reachability is listed as supported for Python. Lockfiles/manifests: pip (pinned `*requirement*.txt` / `.pip`, `setup.py` via Dynamic Dependency Resolution, beta), pip-tools, Pipenv (`Pipfile.lock`), Poetry (`poetry.lock`), uv (`uv.lock`). From Semgrep CLI 1.184.0, unpinned `requirements.txt` specifiers (`>=`, `~=`, no version) can produce findings labelled "Needs review" that never appear as "Priority". — [Supply Chain feature support](https://docs.semgrep.dev/semgrep-supply-chain/sca-feature-support)
- **Verdict vocabulary [VENDOR DOC].** Reachable ("A finding is always reachable if the only way to fix the vulnerability is to upgrade the dependency"); Conditionally reachable ("Conditionally reachable findings require manual review"); Unreachable; **No reachability analysis** (vulnerable version in use but no reachability rule exists for it). — [Semgrep Supply Chain overview](https://docs.semgrep.dev/semgrep-supply-chain/overview)
- **Transitive dependencies [VENDOR DOC].** Transitive dependencies are scanned for known-vulnerable versions, but Supply Chain does not check "the source code of your project's dependencies" for reachability. In ecosystems that allow indirect use as if direct, a transitive finding can be flagged unreachable if not used directly. — [Semgrep Supply Chain overview](https://docs.semgrep.dev/semgrep-supply-chain/overview)
- **Semgrep's own argument against transitive reachability [VENDOR MARKETING, 2024-05-16].** Kyle Kelly (Semgrep) argued transitive reachability has "low actionability" and a high false-positive rate, and that it was excluded from Semgrep's must-have features "at least for now"; "Path-to-Transitivity" was described as under exploration. The post presents no data for the transitive claims. — [Overrated and underperforming: transitive reachability analysis](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)
- **Pricing and free tier (retrieved 2026-11-16) [VENDOR PRICING PAGE].** Free Edition: up to 10 contributors, 10 repositories (private "10 max"), 60 AI credits; public repositories "Unlimited" on all plans. Teams: "Starting at $30 / month per contributor" per product (Code $30, Supply Chain $30, Secrets $15), max 500 private repos. Enterprise: custom. The comparison table ticks Reachability Analysis, SCA, malicious dependency detection, EPSS, SBOM, license compliance and dependency search in Free, Teams and Enterprise alike. No dedicated open-source programme is described. — [Semgrep pricing](https://semgrep.dev/pricing)
- **Rule openness.** The Semgrep engine repository is LGPL-2.1, but Semgrep's rules are under the "Semgrep Rules License v1.0", which limits use to internal business purposes and does not permit redistribution or offering the rules as a service. — [Semgrep Rules License](https://semgrep.dev/legal/rules-license); [semgrep/semgrep on GitHub](https://www.github.com/semgrep/semgrep). (Search-snippet level; I did not confirm the license page names Supply Chain rules specifically.)
- **Accuracy claim [VENDOR STUDY, 2022, restated 2024].** Semgrep's 2022 study: 1,100 open-source projects, 1,614 Dependabot alerts, "only 31 were reachable in the project's code" (about 2%). The same post's chart caption says 1,644, an unreconciled discrepancy. Methodology was Semgrep's own engine judging reachability; no independent ground truth. — [Overrated and underperforming](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)

### Inferences
- The "98% false-positive reduction" figure commonly attributed to Semgrep is the complement of the 31/1,614 result above. It measures "Semgrep's rule did not match", not verified non-exploitability, and it covers first-party usage only.
- Because coverage is per-rule, Semgrep is the one major vendor with an explicit, documented "no rule exists" state ("No reachability analysis"). That is a coverage-unknown state, not an analysis-uncertainty state: when a rule exists, the output is reachable / conditionally reachable / unreachable with no "analysis could not decide" verdict.
- Semgrep's Python weakness for a positioning argument: no analysis of calls made by dependencies into a vulnerable function (the transitive case), and nothing below high severity.
- The free tier does include reachability on paper, but the paid-subscription qualifier on the coverage statement means the breadth of rules a free user actually receives is not established by the docs.

### Gaps
- What fraction of all Python (PyPI) advisories have a Semgrep reachability rule: no published number found. Only the severity-scoped statements above.
- Whether free-tier users get the full reachability rule set or a subset: the pricing table and the feature-support page point in different directions and I found no page resolving it.
- Whether Semgrep shipped transitive reachability after the May 2024 post: the pricing table links a "Reachability for transitive dependencies" comparison page, but the overview doc (retrieved 2026-11-16) still says dependency source is not analysed. Unresolved.
- No independent (non-Semgrep) accuracy evaluation of Semgrep Supply Chain on Python was found.

---

## 2. Endor Labs: Python function-level reachability, noise-reduction claims, free offering, research, open datasets

### Takeaway
Endor Labs is the reference call-graph vendor: static function-level reachability including transitive dependencies, Python supported, with headline claims of "fewer than 9.5% of vulnerabilities reachable" (2024 report) and 80 to 95% finding reduction. In March 2026 it launched AURI with a free, no-account Developer tier, but sources conflict on whether that free tier includes reachability; the pricing page places reachability in the paid "Core" plan.

### Cited Findings
- **Verdict definitions [VENDOR DOC].** Reachable Function: "there is a path from the developer-written code to a vulnerable function". Unreachable Function: "no path exists from the source code to the vulnerable function". **Potentially Reachable Function**: used when "call graph analysis is unsupported for a given language or package manager". Dependency-level equivalents exist, including Potentially Reachable Dependency ("cannot definitively determine whether the application uses a dependency"). — [Endor Labs docs: reachability analysis](https://docs.endorlabs.com/scan/sca/reachability-analysis)
- **Requirements [VENDOR DOC].** Function-level analysis requires a "Successful project build and client call graph generation." If the build fails, the scan falls back to "pre-computed reachability", "A manifest-based analysis that assesses whether vulnerabilities in transitive dependencies can be reached from your direct dependencies", which "requires no code compilation, builds, or full call graph generation." — [Endor Labs docs: reachability analysis](https://docs.endorlabs.com/scan/sca/reachability-analysis)
- **Python [VENDOR DOC, via search snippet].** Call paths are listed as supported for Java, Python, Rust, JavaScript, Go, .NET (C#), Kotlin and Scala; Python package managers listed include pip, Poetry, uv and Bazel. The docs say Endor uses dynamic call graphs internally to benchmark and refine its static call graphs. — [Endor Labs docs (print view)](https://docs.endorlabs.com/scan/sca/_print.html)
- **Stated limitations.** The reachability docs page states no limitations on dynamic dispatch, reflection or false negatives; it calls function-level analysis "the most accurate way to determine exploitability". — [Endor Labs docs: reachability analysis](https://docs.endorlabs.com/scan/sca/reachability-analysis)
- **Phantom dependencies [VENDOR DOC].** Defined as "packages that your codebase uses but does not explicitly declare", detected by analysing which functions the source actually invokes. — [Endor Labs docs: reachability analysis](https://docs.endorlabs.com/scan/sca/reachability-analysis)
- **2024 Dependency Management Report numbers [VENDOR RESEARCH, reported 2024-09-16 by Help Net Security].** Fewer than 9.5% of vulnerabilities across seven languages have a call path to the vulnerable function; restricting work to reachable issues could cut remediation cost by over 90.5%; 80% of reachable vulnerabilities have an EPSS of 1% or less, so combined prioritisation focuses on under 5% of total vulnerabilities; 47% of advisories contain no code-level vulnerability information and only 2% name affected functions; 51% reference fix commits; nearly 70% of advisories are published after the security release, median delay 25 days; of 1,250 updates from vulnerable to non-vulnerable versions, 24% required a major version update. Python-specific: updating the top 20 Python components removes more than 75% of findings; Python phantom dependencies range from 0 to 60% of dependencies among customers and account for up to 85% of vulnerabilities. — [Help Net Security, 2024-09-16](https://www.helpnetsecurity.com/2024/09/16/open-source-software-dependencies/); report landing page: [Endor Labs 2024 Dependency Management Report](https://www.endorlabs.com/lp/2024-dependency-management-report)
- **Product-page claims [VENDOR MARKETING].** Endor's product pages claim cutting SCA findings by 92%, and 98% noise reduction when reachability is combined with EPSS. — [Endor Labs: SCA with Reachability](https://www.endorlabs.com/use-cases/reachability-based-sca) (search-snippet level)
- **2025 report.** "State of Dependency Management 2025" is about AI coding agents and MCP-server supply chain risk; I did not retrieve reachability statistics from it. — [Endor Labs State of Dependency Management 2025](https://www.endorlabs.com/state-of-dependency-management-2025)
- **Pricing (retrieved 2026-11-16) [VENDOR PRICING PAGE].** Developer: "FREE", "no account required", "AURI for Developers is a free tier designed for individual developers", "There is no UI, policies, or scan history." Core: no list price; "Reduce noise and friction ... with reachability, prioritization, and policies." Pro: no list price. "Pricing is seat-based and varies slightly depending on the SKU." No free-for-open-source offer on the page. — [Endor Labs pricing](https://www.endorlabs.com/pricing)
- **AURI launch (March 2026) [SECONDARY press].** Free developer tier via MCP server, CLI and VS Code / Cursor / Windsurf integrations; one report says the free product runs on the developer's machine and pulls only vulnerability intelligence from Endor's servers. One outlet states "paid tiers add reachability, policies, reporting, and team controls." Endor claims an average 80% to 95% reduction in findings for enterprise customers. — [VentureBeat](https://venturebeat.com/technology/endor-labs-launches-free-tool-auri-after-study-finds-only-10-of-ai-generated); [SecurityBrief](https://securitybrief.news/story/endor-labs-launches-auri-to-secure-ai-driven-coding)
- **Independent hands-on observation [INDEPENDENT, 2024-10-31, article written in collaboration with Raven.io].** James Berthoty reports Endor on his own repository returned 20 vulnerabilities of which only 4 were actually exploitable, and describes function-level static reachability as "consistently" a 90 to 99% reduction in counts. — [Latio Pulse: Comparing Static and Runtime Reachability](https://pulse.latio.tech/p/comparing-static-and-runtime-reachability)

### Inferences
- Endor's "Potentially Reachable" is a coverage fallback (language or package manager unsupported, or cannot tell if a dependency is used). The docs do not describe it as being emitted when a supported-language call graph hits an unresolvable dynamic call. A tool that returns `unknown` specifically because of `getattr`/`eval`/name-escape in analysed code is making a narrower and different promise.
- The 9.5% figure is a cross-language aggregate over Endor's own customer and corpus data, measured by Endor's own call graphs. It is not a Python-only number and has no independent ground truth.
- Endor's free Developer tier is the closest commercial thing to "no account, runs locally", but the vendor's own pricing page positions reachability as a Core (paid) feature.

### Gaps
- Whether AURI's free Developer tier performs function-level reachability for Python: sources conflict (pricing page and one press outlet say reachability is paid; other coverage describes reachability as central to AURI). Not resolved. This is the single most important fact to verify by hand before publishing a positioning claim.
- Any Endor-published open dataset of vulnerable-function annotations: none found in this research. I did not find evidence either way; do not state that none exists without checking.
- Endor's Python-specific docs page URL I tried returned 404, so Python-specific limitations (decorators, dynamic imports, frameworks) are unconfirmed.
- No dollar prices are published.

---

## 3. Snyk "Reachable vulnerabilities" / reachability analysis: languages in 2026, Python granularity, plan gating

### Takeaway
Snyk's reachability analysis lists Python (pip, poetry, pipenv) as Generally Available alongside Java and JavaScript/TypeScript, with C# in Early Access. It is call-graph based, requires uploading source to Snyk, and its negative verdict is deliberately worded "NO PATH FOUND" rather than "unreachable".

### Cited Findings
- **Language status (retrieved 2026-11-16) [VENDOR DOC].** Java (Maven, Gradle) GA; JavaScript/TypeScript (npm, Yarn, pnpm) GA; Python (pip, poetry, pipenv) GA; C# (NuGet, paket) Early Access. — [Snyk docs: Reachability analysis](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **Granularity [VENDOR DOC].** Reachability checks whether the application is "calling a code element (for example, functions, classes, modules, and more)", by analysing the application's call graph against the call graphs of open-source dependencies. The page does not use the phrase "function-level". — [Snyk docs: Reachability analysis](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **Verdicts [VENDOR DOC].** `REACHABLE`, `NO PATH FOUND`, `NOT APPLICABLE`. A "NO PATH FOUND" result "does not mean that the vulnerability is completely unreachable or unexploitable." — [Snyk docs: Reachability analysis](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **Dynamic features [VENDOR DOC].** "it is not always possible to give a precise answer when reflection programming is used." No Python-specific limitations are listed. — [Snyk docs: Reachability analysis](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **Source upload and integrations [VENDOR DOC].** GA via SCM integrations (GitHub, GitHub Enterprise, Bitbucket, GitLab, Azure Repos, brokered). Early Access via Snyk CLI and CI integrations; "By default, Snyk uploads source code from the current working directory for Reachability analysis." Limits: 300,000 files, 3 GB total, 1 MB per file. — [Snyk docs: Reachability analysis](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **History.** Snyk published separate announcements for Python reachability in Early Access and then GA. — [Snyk updates: Reachability for Python GA](https://updates.snyk.io/reachability-for-python-ga/); [Snyk updates: early access](https://updates.snyk.io/reachability-for-python-is-now-available-in-early-access-306203/) (titles from search results; dates not retrieved)

### Inferences
- Snyk's "NO PATH FOUND" plus explicit disclaimer is an honest negative, but there is no separate verdict distinguishing "analysed, no path" from "analysis was blocked by something dynamic". `NOT APPLICABLE` appears to cover the cases where no vulnerable-function data exists.
- Snyk reachability for Python is not usable offline or without sending code to Snyk.

### Gaps
- Plan gating: the docs page read does not name a plan. Snyk reachability has historically been an Enterprise-plan feature, but I did not confirm that for 2026 from a primary source. Treat as unverified.
- Whether Snyk Python reachability covers transitive dependencies' call graphs, and what share of Python advisories carry vulnerable-function data: not found.
- Dates of the Python Early Access and GA announcements were not retrieved.

---

## 4. Socket and Coana: state in 2026, Python support tiers, pricing, anything open-sourced

### Takeaway
Socket acquired Coana on 2025-04-23 and now ships three reachability levels: dependency reachability (all plans including Free), precomputed reachability (Team and up, manifest only), and full application reachability (formerly "Tier 1", Enterprise plan only), which is the function-level call-graph analysis and supports Python. Socket is the most explicit major vendor about conservative defaults: uncertain cases are marked reachable, and there is a documented "unknown" status.

### Cited Findings
- **Acquisition [SECONDARY press / press release].** Socket announced the acquisition of Coana, a Danish reachability startup, on 2025-04-23 for an undisclosed sum; the Coana team joined Socket. Socket claims Coana's engine eliminates "up to 80%" of false positives. — [GlobeNewswire press release, 2025-04-23](https://globenewswire.com/news-release/2025/04/23/3066431/0/en/Socket-Acquires-Coana-to-Bring-Best-in-Class-Reachability-Analysis-to-Modern-SCA.html); [BankInfoSecurity](https://www.bankinfosecurity.com/socket-acquires-startup-coana-to-boost-code-risk-precision-a-28068)
- **Tier availability (retrieved 2026-11-16) [VENDOR DOC].** "dependency reachability on Free/Team/Business/Enterprise, precomputed reachability on Team/Business/Enterprise". — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis)
- **Full application reachability gating [VENDOR DOC].** It "requires an Enterprise plan (Enterprise trials qualify) and an API token." It works by "constructing a model of your application called a call graph" over both application code and dependencies, and detects phantom dependencies. — [Socket docs: Full application reachability](https://docs.socket.dev/docs/full-application-reachability)
- **Naming and timeline [VENDOR BLOG, via search snippets].** Tier 1 reachability launched September 2025 for enterprise customers; Socket renamed the tiers in June 2026, so "Tier 1" in older material is today's "Full Application Reachability". — [Socket blog: Introducing Tier 1 reachability](https://socket.dev/blog/introducing-tier-1-reachability); [Socket blog: precomputed reachability](https://socket.dev/blog/announcing-precomputed-reachability-analysis-in-socket)
- **Python requirements [VENDOR DOC].** "Python 3.11 or newer"; "[PyPy] is recommended, as it can speed up the analysis 2-3x"; uv 0.6.8+; Node.js 22+ on PATH. Memory 8 GB minimum, 32 GB recommended. Per-project time P50 1 min, P90 3 min, P99 30 min. Run locally to "keep source code on your infrastructure", or as an experimental managed daily scan on Socket's infrastructure. — [Socket docs: Full application reachability](https://docs.socket.dev/docs/full-application-reachability)
- **Python CLI [open-source client].** `socket-python-cli` has a `--reach` flag that runs the Coana engine and auto-installs `@coana-tech/cli`. — [SocketDev/socket-python-cli PR 125](https://github.com/SocketDev/socket-python-cli/pull/125)
- **Active maintenance.** The Coana engine changelog shows Python-specific fixes through version 15.14.2 (2026-11-06, uv workspace virtualenv handling). — [Socket docs: Reachability analysis changelog](https://docs.socket.dev/docs/reachability-analysis-changelog)
- **Conservatism and error admission [VENDOR DOC].** "no analysis is ever perfect, and in very rare cases, vulnerabilities may be incorrectly reported as unreachable." The analysis is "intentionally conservative: a vulnerability will only be marked as unreachable if there is strong confidence that it truly cannot be exploited." — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis)
- **Unknown status [VENDOR DOC].** When no vulnerable-function specification exists yet for a vulnerability, "it is marked with an *unknown* reachability status"; this also applies when a vulnerability cannot be tied to a specific part of a package (common for CLI tools). — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis)
- **Uncertain means reachable [VENDOR BLOG, search-snippet only, page returned 403].** Coana's analyses are sometimes uncertain about reachability, and in those cases the vulnerability is marked reachable. — [Socket blog: The Coana approach to reachability analysis](https://socket.dev/blog/the-coana-approach-to-reachability-analysis)
- **Dynamic features [VENDOR DOC].** The docs name "reflection in Java and dynamic reads and writes in JavaScript" and a "best-effort mechanism" for reflectively loaded packages. `eval`, `getattr`, monkeypatching and Python dynamic imports are not mentioned. The docs note dynamically typed languages cost more to analyse because "Static type information allows the analysis to more precisely determine which functions may be called." — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis); [Socket docs: Full application reachability](https://docs.socket.dev/docs/full-application-reachability)
- **Scope limit [VENDOR DOC].** "the analysis is limited to interactions that occur within code and does not consider uses of dependencies that happen outside of code." .NET is class-level; Rust is class-level in precomputed mode. — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis)
- **Socket on false negatives [VENDOR BLOG, search-snippet].** Socket itself writes that ignoring a vulnerability deemed unreachable when it is in fact reachable "poses a significant risk" and that assessing the false-negative rate is challenging. — [Socket blog: How to evaluate an SCA with reachability](https://socket.dev/blog/how-to-evaluate-an-sca-with-reachability)
- **Pricing [THIRD-PARTY AGGREGATORS ONLY, 2026; socket.dev/pricing returned 403].** Team about $25 per developer per month; Business about $50 per developer per month; Enterprise custom; Free tier with limits that reportedly changed in July 2026. Aggregators disagree on minimum seats. — [toolradar](https://toolradar.com/tools/socket-dev/pricing); [usagepricing.com change log](https://usagepricing.com/blueprint/activity/socket-2026-07-29-free-tier-dependency-limit). Low confidence; confirm on [socket.dev/pricing](https://socket.dev/pricing).

### Inferences
- Function-level Python reachability from Socket/Coana is Enterprise-only. The free and self-serve tiers get package-level ("dependency") and manifest-only precomputed results.
- Socket's "unknown" is, like Semgrep's "no reachability analysis", a missing-data state (no vulnerable-function spec), not a state emitted because the analysed code contained an unresolvable dynamic construct. Analysis uncertainty is folded into "reachable".
- The CLI wrapper is open source but the Coana engine it downloads is a closed product requiring an Enterprise token.

### Gaps
- Whether any part of the Coana engine or its vulnerable-function database has been open-sourced: nothing found; not confirmed either way.
- Socket's own vendor comparison post ([comparing-reachability-analysis-providers](https://socket.dev/blog/comparing-reachability-analysis-providers)) could not be read (403). It likely contains a side-by-side of Python support across vendors; worth a manual read, with the caveat that it is a vendor's comparison of competitors.
- Authoritative 2026 list prices and whether Socket has a free-for-open-source programme covering reachability.
- Python maturity label: the docs give requirements but no GA/beta label for Python.

---

## 5. Other and newer entrants: Python function-level reachability yes/no, free tier yes/no

### Takeaway
Many vendors claim Python reachability, but only a handful document function-level static analysis for Python (Endor, Socket/Coana Enterprise, Snyk, Hopper, Arnica, Checkmarx, Mend, Backslash by claim). The two free-with-platform offerings that are well documented, GitLab and GitHub, are respectively package-level only and JavaScript/TypeScript only. A new LLM-agent triage category (ZeroPath and others) emerged in 2026 and explicitly admits it can miss dynamic dispatch.

### Cited Findings

Summary table (Y = documented, N = documented absent, ? = not established in this research):

| Vendor | Approach | Python function-level reachability | Free tier with it | Source |
|---|---|---|---|---|
| GitHub Dependabot | Static, CodeQL call graph | **N** (JS/TS only, public preview 2026-10-28) | Free during preview, GitHub Enterprise Cloud only | [GitHub Changelog 2026-10-28](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/) |
| GitLab static reachability | Static, import-path metadata | **N** (package-level; Python in beta) | N (Ultimate tier) | [GitLab docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/) |
| Aikido | Static graph + AI triage | ? (function-level documented generally; Python specifics not confirmed) | ? (free plan exists; whether reachability is in it not confirmed) | [Aikido help](https://help.aikido.dev/reachability-analysis/introduction-to-reachability-analysis) |
| Arnica | Static | **Y** (claimed) | ? | [Arnica announcement](https://www.arnica.io/announcement/new-feature-function-level-reachability-support-for-python) |
| Hopper | Static, points-to + call graph | **Y** (claimed, "certain patterns in Python") | N found (demo only) | [Hopper blog 2025-05-08](https://www.hopper.security/post/beyond-packages-precision-with-function-level-reachability) |
| Backslash | Static, extends into SAST | ? (Python listed as supported language, July 2024) | ? | [Intellyx brief 2024-07-28](https://intellyx.com/2024/07/28/backslash-innovative-approach-to-application-security-scanning/) |
| Oligo | Runtime agent (function executed) | ? for Python specifically | ? | [Oligo: Reachability vs. Exploitability (PDF)](https://go.oligo.security/hubfs/reachability-vs-exploitability.pdf) |
| Kodem | Runtime, eBPF | ? (Python CVE pages exist) | ? | [Kodem comparative study](https://www.kodemsecurity.com/resources/comparative-study-of-reachability-analysis-in-appsec) |
| Checkmarx (Exploitable Path) | Static | **Y** per docs (Python listed with Java, JS, C#) | N found | [Checkmarx docs: Exploitable Path](https://docs.checkmarx.com/en/34965-19120-exploitable-path.html) |
| Mend | Static | **Y**, status ambiguous (beta on one page) | N found | [Mend docs: SCA Reachability scope](https://docs.mend.io/platform/latest/sca-reachability-scope) |
| JFrog (Contextual Analysis) | Per-CVE applicability scanners | Partial: scanner-per-CVE, not a general call graph | N found (Advanced Security) | [JFrog docs: Contextual analysis of CVEs](https://docs.jfrog.com/security/docs/contextual-analysis-of-cves-1) |
| Black Duck | Static / "AI SCA Reachability" | ? (sources conflict) | N found | [Black Duck blog](https://www.blackduck.com/blog/vulnerability-reachability-in-sca.html) |
| ZeroPath | LLM agent reads source | Y in the sense of agent-traced calls on PyPI; probabilistic | ? ("free security scan" request only) | [ZeroPath blog 2026-08-06](https://zeropath.com/blog/reachability-exploitability-triage) |
| Myrror, Contrast, Wiz, RunSafe | not researched to a citable level | ? | ? | see Gaps |

Details:
- **GitHub Dependabot reachability [VENDOR CHANGELOG, 2026-10-28].** Public preview for JavaScript and TypeScript only (npm, Yarn, pnpm lockfile). Available on GitHub Enterprise Cloud; free during preview, no GitHub Advanced Security licence required, Actions minutes not billed. Verdicts: **Reachable** ("at least one call path to the vulnerable function"); **Potentially reachable** (analysis "couldn't determine whether your code calls the vulnerable function"; treat as reachable); **Unreachable**; **Reachability unavailable** (alert could not be analysed). Uses curated vulnerable-function data plus a CodeQL call graph over the repository and its dependencies. Verdicts never close or dismiss alerts. Python is not mentioned. — [GitHub Changelog](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/)
- **GitHub's earlier Python attempt [SECONDARY, unverified].** A DEV Community post says GitHub piloted a "vulnerable calls" beta for Python alerts and discontinued it in late 2024. Not confirmed against GitHub's own documentation. — [DEV Community](https://dev.to/instasla/overcome-dependabot-alert-fatigue-dev-strategies-1c2c)
- **GitLab static reachability [VENDOR DOC].** Ultimate tier. Python (pip, pipenv, poetry, uv), JS/TS, Java, each listed as Beta in the language table although the feature history says "Generally available" in GitLab 19.0. Package-level: each SBOM dependency gets "Yes", "Not Found" (analysis ran, no usage detected) or **"Not Available"** (analysis did not run). "Not Found" does not guarantee the dependency is unused. Python limits: `Pipfile.lock` not supported (only `pipenv.graph.json`); optional dependencies mis-marked with pipdeptree, e.g. `passlib[bcrypt]` leaves `bcrypt` "not_found". — [GitLab docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/)
- **Aikido [VENDOR DOC].** Builds "a lightweight, language- and framework-aware graph" of structural, call and data-flow relations and asks whether there is "at least one valid execution path from any entry point to this anchor". Uses a "conservative under-approximation": code is marked unreachable only with high confidence; "Dynamic language features like reflection, dynamic imports, metaprogramming can make parts of the call graph unclear", and in ambiguous cases Aikido keeps the issue or lowers its severity. — [Aikido help: Introduction to reachability analysis](https://help.aikido.dev/reachability-analysis/introduction-to-reachability-analysis). A free plan with no credit card exists per third-party reviews. — [AppSecSanta: Aikido](https://appsecsanta.com/aikido)
- **Arnica [VENDOR MARKETING, undated, page footer 2026].** Announces function-level reachability extended to Python with "reachability confidence indicators"; no technical detail, no plan information, no limitations. — [Arnica announcement](https://www.arnica.io/announcement/new-feature-function-level-reachability-support-for-python)
- **Hopper [VENDOR MARKETING, 2025-05-08].** Static points-to analysis and call graph, "custom modeling" for dynamic patterns including "certain patterns in Python"; claims "reduction of noise by over 93%" across its customer base; asserts package/class-level reachability yields only roughly 20 to 40% reduction. Demo only, no pricing. — [Hopper blog](https://www.hopper.security/post/beyond-packages-precision-with-function-level-reachability)
- **Runtime vendors [INDEPENDENT, 2024-10-31, written with Raven.io].** Latio lists Raven.io, Oligo, Kodem and Sweet Security as agent-based function-level runtime reachability; Sysdig and Aqua as package-level runtime ("loaded or not loaded"); Endor and Backslash as static function-level. — [Latio Pulse](https://pulse.latio.tech/p/comparing-static-and-runtime-reachability). A 2025 Hacker News expert piece lists "function executed" support from Raven, Miggo, Oligo and Kodem. — [The Hacker News, July 2025](https://thehackernews.com/expert-insights/2025/07/everything-to-know-about-runtime.html)
- **JFrog [VENDOR DOC, search-snippet].** Contextual analysis checks reachability, configuration and runtime conditions; about one third of its contextual-analysis scanners do not use reachability at all. Python is covered. — [JFrog docs](https://docs.jfrog.com/security/docs/contextual-analysis-of-cves-1)
- **Checkmarx [VENDOR DOC, search-snippet].** Exploitable Path is supported for Python, Java, JavaScript and C#; enabling it globally does not retroactively apply to existing projects. — [Checkmarx docs](https://docs.checkmarx.com/en/34965-19120-exploitable-path.html)
- **Mend [VENDOR DOC, search-snippet].** Python reachability via Mend CLI and repo integrations for pip, Poetry, uv, pipenv; limited Conda; not supported in dedicated instances; one page lists Python as beta. — [Mend docs](https://docs.mend.io/platform/latest/sca-reachability-scope)
- **Black Duck [conflicting].** A Black Duck blog says reachability is available only for Java projects; a later write-up of "Black Duck Signal" describes AI SCA reachability "across programming languages" without naming them. — [Black Duck blog](https://www.blackduck.com/blog/vulnerability-reachability-in-sca.html); contradicted by [third-party write-up](https://www.bastionzero.com/blog/black-duck-signal-agentic-fix-ai-vulnerability-remediation)
- **ZeroPath, LLM-agent triage [VENDOR BLOG, 2026-08-06].** "ZeroPath's AI agent checks whether each dependency CVE is reachable and exploitable in your app", reading source directly rather than "a precomputed static call graph"; 13 packaging ecosystems including PyPI. Verdicts: "likely exploitable, needs review, likely not exploitable, or not yet analyzed". Admitted limits: "Reachability is an AI-assisted, probabilistic signal, and it can miss reflection, dynamic dispatch, and deserialization"; "ZeroPath never shows 'not tested' as 'safe.'" — [ZeroPath blog](https://zeropath.com/blog/reachability-exploitability-triage)
- **Independent benchmark of LLM agents on this task [INDEPENDENT ACADEMIC, arXiv 2026-09-07, accepted EMNLP 2026].** VEX-Bench: 75 expert-labelled real-world cases across Python, Java and Go; nine models, three agent harnesses. Best models (GPT-5.5, Claude Opus 4.6) reach about 80% F1 on binary exploitability status; only GPT-5.5 exceeds 70% macro-F1 on fine-grained justification. — [arXiv:2609.08040](https://arxiv.org/abs/2609.08040)

### Inferences
- The two platform-bundled offerings a typical open-source Python maintainer could reach without buying a security product, GitHub and GitLab, do not provide Python function-level reachability as of November 2026 (GitHub: no Python; GitLab: Python but package-level, Ultimate only).
- GitHub's four-way verdict set (Reachable / Potentially reachable / Unreachable / Reachability unavailable) is the clearest mainstream precedent for separating "analysis could not decide" from "analysis did not run". A new tool with an explicit `unknown` verdict can cite it as convergent design rather than claim novelty for the idea itself.
- LLM-agent triage at about 80% F1 on a 75-case benchmark means roughly one in five verdicts is wrong on binary status; the benchmark does not report which direction the errors go, which matters for a tool whose worst failure is a false "not reachable".

### Gaps
- Myrror, Contrast, Wiz, RunSafe, Kodem pricing, Oligo Python coverage, Backslash pricing and current Python status: no citable primary source retrieved. One directory lists Backslash and Kodem as "Free" ([gracker.ai](https://gracker.ai/cybersecurity-tools/backslash-security-10736)); this is not authoritative and should not be relied on.
- Aikido: whether function-level reachability covers Python and whether it is in the free plan. The help page was truncated before the language table.
- Arnica: announcement date and plan.
- GitHub: whether the Dependabot preview will reach Python, and whether it will be free for public repos at GA.

---

## 6. Vendor claims on the share of CVEs that are unreachable, and independent criticism

### Takeaway
Vendor-published "unreachable" shares cluster at 80 to 98% (Semgrep about 98%, Endor more than 90.5%, Hopper more than 93%, Socket "up to 80%", Endor enterprise average 80 to 95%), all self-measured with the vendor's own tool as the oracle. Independent and competitor criticism centres on false negatives at framework and transitive boundaries, the gap between "function is called" and "exploitable", and the argument that patching is often cheaper than analysing.

### Cited Findings

Claimed numbers (all **[VENDOR CLAIM]** unless noted):
- Semgrep: 31 of 1,614 Dependabot alerts across 1,100 open-source projects were reachable, about 2% (2022 study, restated 2024-05-16). — [Semgrep blog](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)
- Endor Labs: fewer than 9.5% of vulnerabilities have a call path to the vulnerable function across seven languages; with EPSS, under 5% need attention (2024 report). — [Help Net Security 2024-09-16](https://www.helpnetsecurity.com/2024/09/16/open-source-software-dependencies/)
- Endor Labs: 92% fewer SCA findings; 98% with EPSS (product pages); 80 to 95% average reduction for enterprise customers (AURI launch, March 2026). — [Endor Labs product page](https://www.endorlabs.com/use-cases/reachability-based-sca); [SecurityBrief](https://securitybrief.news/story/endor-labs-launches-auri-to-secure-ai-driven-coding)
- Socket/Coana: eliminates "up to 80%" of false positives (2025-04-23). — [GlobeNewswire](https://globenewswire.com/news-release/2025/04/23/3066431/0/en/Socket-Acquires-Coana-to-Bring-Best-in-Class-Reachability-Analysis-to-Modern-SCA.html)
- Hopper: "reduction of noise by over 93%" (2025-05-08). — [Hopper blog](https://www.hopper.security/post/beyond-packages-precision-with-function-level-reachability)
- Generic industry line, unsourced even by the vendor repeating it: SCA tools historically produce ">90% of vulnerabilities are false positives". — [Semgrep blog](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)
- **[INDEPENDENT, anecdotal, 2024-10-31]** Berthoty: function-level static reachability is "consistently" a 90 to 99% reduction; JavaScript example of about 400 findings from 10 libraries falling to about 100 at package level and 4 at function level. — [Latio Pulse](https://pulse.latio.tech/p/comparing-static-and-runtime-reachability)

Criticism:
- **Latio / James Berthoty, "Does Reachability Matter?" [INDEPENDENT, 2024-04-16].** Section titled "Reachability has a false negative problem": tools can miss CVE edge cases and may lack full application context (a data flow that happens upstream in another project). Argues the first question should be "can we patch this?" rather than "are we vulnerable?". Notes reachability definitions are muddled across vendors (five types: function-level, package baselining at runtime, internet reachability, dependency-level, package-in-image; plus two added by Backslash). — [Latio: Does Reachability Matter?](https://latio.beehiiv.com/p/does-reachability-matter)
- **Latio, static vs runtime [INDEPENDENT but written in collaboration with a runtime vendor, 2024-10-31].** "Certainty is a hard thing from static analysis!"; "Only runtime reachability hits the actual goal: knowing if you're actually vulnerable or not."; exploitability discussions are "very language dependent". PyYAML example: static reachability shows `load` is called but "can never tell you things like if the function is only executing in lower environments." Also: on his own repo, 20 reachable findings versus 4 actually exploitable. — [Latio Pulse](https://pulse.latio.tech/p/comparing-static-and-runtime-reachability)
- **Konvu [COMPETITOR VENDOR BLOG, 2026-04-06, updated 2026-10-19].** Four real CVEs where function-level reachability was wrong, three false negatives and one false positive, all Node.js: CVE-2022-29078 (EJS via Express `res.render()`), CVE-2024-45590 (body-parser via `express.urlencoded()`), CVE-2022-0155 (follow-redirects via `axios.get()`), and CVE-2026-25639 (axios, flagged reachable although the config is hardcoded). Stated causes: "It cannot trace framework internals and re-exports"; "It cannot trace transitive dependency chains"; "It has very limited dataflow or taint analysis"; "The call graph has a gap at the boundary between app code and framework code." No tools are named and no Python cases are included. — [Konvu blog](https://konvu-website.pages.dev/blog/reachability-analysis)
- **Sonatype [VENDOR BLOG and DOC].** Names "air gaps", places where a reachability relationship exists but is not visible in source (REST calls, dynamic method invocation), as "a huge source of missed vulnerabilities (false negatives)". Its technical docs concede that for JavaScript, a call that cannot be statically resolved produces no edge and is reported as not reachable. — [Sonatype blog](https://www.sonatype.com/blog/prioritizing-open-source-vulnerabilities-is-reachability-useful); [Sonatype reachability technical overview](https://help.sonatype.com/en/reachability-analysis-technical-overview.html) (search-snippet level)
- **Semgrep on competitors' transitive reachability [COMPETITOR VENDOR, 2024-05-16].** Call-graph transitive reachability mislabels vulnerabilities as reachable when real-world conditions (e.g. parameter configurations) are unmet. — [Semgrep blog](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)
- **Vendors' own disclaimers.** Snyk: NO PATH FOUND "does not mean that the vulnerability is completely unreachable or unexploitable." — [Snyk docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis). Socket: "in very rare cases, vulnerabilities may be incorrectly reported as unreachable." — [Socket docs](https://docs.socket.dev/docs/static-reachability-analysis). ZeroPath: "not reachable" is a reason to deprioritise, not a licence to ignore critical or KEV-listed advisories. — [ZeroPath blog](https://zeropath.com/blog/reachability-exploitability-triage)
- **Data-quality ceiling [VENDOR RESEARCH].** 47% of advisories carry no code-level vulnerability information and only 2% name the affected functions, so every function-level tool depends on someone curating vulnerable-function data. — [Help Net Security 2024-09-16](https://www.helpnetsecurity.com/2024/09/16/open-source-software-dependencies/)

### Inferences
- Honest phrasing for positioning: "vendors report that 80 to 98% of dependency alerts have no call path to the vulnerable code, measured by their own tools; no independent measurement of the false-negative rate was found for any of them."
- Every published reduction figure treats "tool found no path" as the numerator. None reports how many of the suppressed findings were later shown to be reachable. The only published false-negative evidence found is anecdotal (Konvu's three Node.js cases) and comes from a competitor.
- The criticism literature is overwhelmingly JavaScript and Java. Python-specific failure evidence is essentially absent from public sources, which is itself a gap a Python-first tool with a labelled fixture corpus could fill.
- The independent critics are not disinterested: Berthoty's static-vs-runtime piece was written with Raven.io, Konvu sells an alternative, Semgrep and Sonatype sell competing approaches.

### Gaps
- No Chainguard blog post critiquing reachability was found; searches returned only unrelated Chainguard material. Do not attribute a reachability critique to Chainguard.
- No tl;dr sec original critique was located (the newsletter links others' posts); nothing citable found.
- No academic or independent head-to-head benchmark of commercial SCA reachability tools on Python was found. VEX-Bench (section 5) evaluates LLM agents, not commercial products.
- Hacker News and Reddit threads were not retrieved; no citable community discussion is included here.

---

## 7. Hard problems for Python reachability, how vendors say they handle them, and who exposes an explicit "unknown" verdict

### Takeaway
Vendors acknowledge dynamic features in one or two sentences and resolve the uncertainty silently in one direction: Socket/Coana and Aikido toward "reachable/keep the issue", Sonatype (for JavaScript) toward "not reachable". Explicit non-binary verdicts do exist, but nearly all of them mean "we had no data or did not run" rather than "the code we analysed contains something we cannot resolve"; GitHub's "Potentially reachable" (JS/TS only) is the one documented exception.

### Cited Findings

How each vendor describes handling uncertainty:
- **Socket/Coana.** Conservative: marked unreachable only with "strong confidence"; uncertain cases marked reachable; names Java reflection and JavaScript dynamic property access, with nothing Python-specific; notes dynamically typed languages are costlier and less precise to analyse. — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis); [Socket docs: Full application reachability](https://docs.socket.dev/docs/full-application-reachability); [Socket blog (snippet)](https://socket.dev/blog/the-coana-approach-to-reachability-analysis)
- **Aikido.** "Dynamic language features like reflection, dynamic imports, metaprogramming can make parts of the call graph unclear"; in ambiguous cases the issue is kept or its severity lowered rather than suppressed. — [Aikido help](https://help.aikido.dev/reachability-analysis/introduction-to-reachability-analysis)
- **Snyk.** "it is not always possible to give a precise answer when reflection programming is used"; negative verdict worded NO PATH FOUND. — [Snyk docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **Endor Labs.** Docs state no dynamic-feature limitations; says it uses dynamic call graphs internally to benchmark static ones. — [Endor docs: reachability analysis](https://docs.endorlabs.com/scan/sca/reachability-analysis); [Endor docs print view](https://docs.endorlabs.com/scan/sca/_print.html)
- **Hopper.** "custom modeling" for dynamic patterns, "certain patterns in Python", framework-aware by "extending the static call graph with domain-specific knowledge". — [Hopper blog](https://www.hopper.security/post/beyond-packages-precision-with-function-level-reachability)
- **Semgrep.** Avoids the call-graph problem by matching a per-CVE pattern in first-party code only; does not analyse dependency source. — [Semgrep overview](https://docs.semgrep.dev/semgrep-supply-chain/overview)
- **Sonatype (JavaScript).** Unresolvable call produces no edge and is reported not reachable. — [Sonatype technical overview](https://help.sonatype.com/en/reachability-analysis-technical-overview.html) (search-snippet level)
- **ZeroPath (LLM agent).** Admits it "can miss reflection, dynamic dispatch, and deserialization". — [ZeroPath blog](https://zeropath.com/blog/reachability-exploitability-triage)

Non-binary verdicts and what they actually mean:

| Vendor | Third-state label | Meaning per vendor docs | Source |
|---|---|---|---|
| GitHub Dependabot (JS/TS only) | Potentially reachable | Analysis "couldn't determine whether your code calls the vulnerable function" | [GitHub Changelog 2026-10-28](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/) |
| GitHub Dependabot (JS/TS only) | Reachability unavailable | Alert could not be analysed (e.g. timeout over three hours) | same |
| Endor Labs | Potentially Reachable | Call graph analysis unsupported for the language or package manager | [Endor docs](https://docs.endorlabs.com/scan/sca/reachability-analysis) |
| Socket | unknown | No vulnerable-function specification exists yet, or vulnerability not tied to a specific part of a package | [Socket docs](https://docs.socket.dev/docs/static-reachability-analysis) |
| Semgrep | No reachability analysis | No reachability rule exists for the advisory | [Semgrep overview](https://docs.semgrep.dev/semgrep-supply-chain/overview) |
| Semgrep | Conditionally reachable | Exploitation depends on extra factors (e.g. OS); manual review required | same |
| Snyk | NOT APPLICABLE / NO PATH FOUND | Not defined in detail on the page; NO PATH FOUND carries a disclaimer | [Snyk docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis) |
| GitLab | Not Available | Analysis did not run | [GitLab docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/) |
| ZeroPath | needs review / not yet analyzed | Agent could not confirm preconditions / not yet run | [ZeroPath blog](https://zeropath.com/blog/reachability-exploitability-triage) |

Structural problems documented in sources:
- Framework delegation and re-exports hide the call into a vulnerable dependency (app calls framework, framework calls vulnerable transitive code). — [Konvu blog](https://konvu-website.pages.dev/blog/reachability-analysis)
- "Air gaps": dynamic method invocation and cross-service calls invisible in source. — [Sonatype blog](https://www.sonatype.com/blog/prioritizing-open-source-vulnerabilities-is-reachability-useful)
- Phantom dependencies (imported but undeclared) are a large Python-specific source of missed findings: 0 to 60% of dependencies and up to 85% of vulnerabilities in Endor's customer data. — [Help Net Security 2024-09-16](https://www.helpnetsecurity.com/2024/09/16/open-source-software-dependencies/). Manifest-only ("precomputed") analysis cannot see them. — [Socket glossary: reachability analysis](https://socket.dev/glossary/reachability-analysis)
- Python packaging edge cases break even package-level tools: extras such as `passlib[bcrypt]`, unsupported lockfile formats. — [GitLab docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/)
- Function-level analysis depends on vulnerable-function data that only 2% of advisories provide. — [Help Net Security 2024-09-16](https://www.helpnetsecurity.com/2024/09/16/open-source-software-dependencies/)
- Reachable is not exploitable: a called function may never receive attacker-controlled input (Konvu's axios false positive), or may only run in non-production environments (Latio's PyYAML example). — [Konvu blog](https://konvu-website.pages.dev/blog/reachability-analysis); [Latio Pulse](https://pulse.latio.tech/p/comparing-static-and-runtime-reachability)

### Inferences
- No commercial vendor documentation retrieved names `getattr`, `eval`/`exec`, monkeypatching, or passing a function by reference as specific Python constructs it handles or degrades on. Vendor docs talk about "reflection" and "dynamic features" generically, with Java and JavaScript examples.
- A defensible differentiator for a new tool is therefore not "we have an unknown verdict" (GitHub, Endor, Socket and Semgrep each have a third state) but "our `unknown` is triggered by specific, named dynamic constructs found in the analysed code, and it carries the reason". Only GitHub's "Potentially reachable" is documented as analysis-uncertainty, and it is not available for Python.
- Vendors that fold uncertainty into "reachable" (Socket, Aikido) are making the same safety choice as "resolve toward unknown rather than a wrong not-reachable", but without telling the user which reachable verdicts are real paths and which are conservative fallbacks. Socket does list the dependency calls for reachable findings, which partly mitigates this.

### Gaps
- No vendor documentation found describing handling of Python decorators, metaclasses, `__getattr__`, plugin entry points, Django/Flask/Celery registration, or `importlib` dynamic imports specifically.
- No public data on how often commercial tools fall back to their conservative path on real Python code (i.e. what share of "reachable" verdicts are uncertainty-driven).
- Coana's published academic work on call-graph construction was not retrieved in this pass; it may give sound/unsound trade-off detail for JavaScript and possibly Python.

---

## 8. Is any vendor's Python function-level reachability free for open-source projects or individual developers with no account?

### Takeaway
No vendor was found whose Python function-level reachability is confirmed free with no account. The nearest candidates are Endor Labs' AURI Developer tier (free, "no account required", but reachability appears to be a paid feature) and Semgrep's free tier (reachability listed, but account required, capped at 10 contributors / 10 repos, rule-based and first-party only).

### Cited Findings
- **Endor Labs AURI Developer.** "FREE", "no account required", for individual developers, no UI or scan history. The same pricing page attaches "reachability" to the paid Core plan, and one press report says "paid tiers add reachability". — [Endor Labs pricing](https://www.endorlabs.com/pricing); [SecurityBrief](https://securitybrief.news/story/endor-labs-launches-auri-to-secure-ai-driven-coding)
- **Semgrep Free Edition.** Reachability Analysis ticked in the free column; 10 contributors, 10 private repos, unlimited public repos; rules under a proprietary licence; the full critical/high coverage statement is scoped to paid subscriptions. — [Semgrep pricing](https://semgrep.dev/pricing); [Semgrep feature support](https://docs.semgrep.dev/semgrep-supply-chain/sca-feature-support); [Semgrep Rules License](https://semgrep.dev/legal/rules-license)
- **Socket.** Free plan gets dependency (package-level) reachability only; precomputed needs Team or higher; function-level full application reachability "requires an Enterprise plan" and an API token. — [Socket docs: Static reachability analysis](https://docs.socket.dev/docs/static-reachability-analysis); [Socket docs: Full application reachability](https://docs.socket.dev/docs/full-application-reachability)
- **Snyk.** Requires uploading source to Snyk through an authenticated integration or CLI. — [Snyk docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)
- **GitHub Dependabot.** Free during preview but JavaScript/TypeScript only and GitHub Enterprise Cloud only. — [GitHub Changelog 2026-10-28](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/)
- **GitLab.** Python supported but package-level and Ultimate tier. — [GitLab docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/)
- **Hopper, ZeroPath, Arnica.** Demo or sales contact only on the pages read; no free tier stated. — [Hopper blog](https://www.hopper.security/post/beyond-packages-precision-with-function-level-reachability); [ZeroPath blog](https://zeropath.com/blog/reachability-exploitability-triage); [Arnica announcement](https://www.arnica.io/announcement/new-feature-function-level-reachability-support-for-python)

### Inferences
- A supportable positioning sentence as of 2026-11-16: "Among the commercial vendors surveyed, none documents free, no-account, call-graph-based function-level reachability for Python. Semgrep's free tier offers rule-based reachability for first-party code behind an account, and Endor Labs' free AURI tier needs no account but its reachability appears to be paid." The Endor half of that sentence must be verified hands-on before publication.
- "Free for open source" programmes specifically covering reachability were not found on any pricing page read (Semgrep, Endor). Semgrep's "unlimited public repositories" is the closest equivalent.

### Gaps
- Hands-on verification of AURI's free tier on a Python project (does it emit function-level reachable/unreachable verdicts?) was not done and is the decisive open question.
- Socket's pricing page and any open-source programme could not be read (403).
- Aikido's free plan contents for reachability on Python are unconfirmed.
- Open-source tools (govulncheck, OSV-Scanner, pip-audit, dep-scan) are deliberately out of scope here; another researcher covers them, and the answer to "is anything free" changes once they are included.
