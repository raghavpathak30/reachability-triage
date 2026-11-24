# Practitioner demand for, and trust in, Python dependency-vulnerability reachability tools (as of 2026-11-16)

Method note: about 20 tool calls (web search, page fetches, and `gh api` for star counts on 2026-11-16). Hacker News was the richest primary source. Searches for Reddit, Lobsters, Mastodon/Bluesky and discuss.python.org threads returned nothing usable (see the Gaps sections). Vendor blogs are flagged as vendor material wherever they are cited.

## 1. How Python developers and AppSec engineers describe alert fatigue (pip-audit, Dependabot, Safety, Snyk)

### Takeaway
The best-documented complaint from 2026 is Filippo Valsorda's "Turn Dependabot off" (2026-02-20) and its HN thread (647 points, 185 comments). The essay is about Go, but the thread turned straight to "why is there no govulncheck for Python?". The pip-audit maintainer answered there that Python reachability is feasible and that advisory symbol data is the bigger obstacle. Demand for symbol-level filtering is real and stated outright. The Python-specific complaint material I found is thinner than the Go/npm material.

### Cited Findings
- 2026-02-20, Filippo Valsorda: "Dependabot is a noise machine." He reports PRs on repos that never call the affected code, and one alert on a repo that does not import the vulnerable package at all. He writes: "False positive alerts are not only a waste of time, they also reduce security by causing alert fatigue." He also writes: "If you use a third-party vulnerability scanner, you should demand at least package-level filtering", with symbol-level filtering via static analysis as the stronger standard. He recommends replacing Dependabot with a scheduled govulncheck Action plus CI runs against the latest dependencies. — [words.filippo.io/dependabot](https://words.filippo.io/dependabot/)
- HN discussion of that essay (item 47094192, ~Feb 2026, 647 points / 185 comments). Chris_Newton: "all naïve tools that only check software and version numbers against a vulnerability database tend to be noisy". indiestack: "A vulnerability in a function you never call is not a security issue — it's noise," and symbol-level filtering "should be the default for every ecosystem, not just Go." nfm: "Client side ReDoS is not relevant to us at all." — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- Same thread, tech2 recommends pip-audit (maybe with Bandit) for Python, admitting it "doesn't have the code tracing ability" but is "better than nothing". mirashii says pip-audit "only tells you that you're using a version that was vulnerable, not that you're using a specific API". — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- GitHub's own response to the noise has been npm-first. In May 2023 it auto-dismissed npm alerts judged low-impact, and said it chose not to "over-index" on any single criterion such as reachability. Its npm devDependencies change auto-dismisses "up to 15%" of alerts. — [GitHub changelog 2023-05-02](https://github.blog/changelog/2023-05-02-dependabot-alerts-now-automatically-dismiss-false-positives-for-npm-public-beta/); [GitHub blog](https://github.blog/security/supply-chain-security/dependabot-relieves-alert-fatigue-from-npm-devdependencies/)
- A third-party README (depquiet) claims GitHub's Dependabot reachability is JS/TS only, Enterprise Cloud only and in preview. This is unverified and should be checked against GitHub docs. — [depquiet README](https://github.com/samuelrojas-dev/depquiet)
- In Python practice, "not affected" is handled by pip-audit's per-ID ignore flag (`--ignore-vuln`), and the ignore list has no expiry. Guides suggest keeping an ignore file with an owner and a review date, because "this is exactly how suppression lists become permanent", and recording a rationale for auditors. I found no pip-audit feature that records a structured "not affected" status. These are secondary guides, some from vendors. — [pip-audit README](https://github.com/pypa/pip-audit); [stackharbor guide](https://stackharbor.com/en/knowledge-base/python-pip-audit-safety/); [lifehacker.dev review](https://lifehacker.dev/tools/pip-audit-honest-review/)
- Academic work frames Dependabot alert fatigue as a research problem in its own right (arXiv 2502.06175, Feb 2025, "Reducing Alert Fatigue via AI-Assisted Negotiation: A Case for Dependabot"). — [arXiv 2502.06175](https://arxiv.org/pdf/2502.06175)

### Inferences
- The strongest demand signal is the clear request for "govulncheck for Python". A pitch framed as "govulncheck-style symbol-level filtering for PyPI advisories" lands on vocabulary practitioners already use.
- Python teams currently get "reachability" from human triage plus ignore-lists. A tool that turns a "not reachable" judgment into a recorded, evidence-backed artifact fills the suppression-rationale gap that the auditor-oriented guides describe.

### Gaps
- I found no Reddit (r/Python, r/netsec, r/devops, r/AppSec), Lobsters, Mastodon/Bluesky or discuss.python.org threads on Python alert fatigue. The searches returned only blogs and docs. That doesn't show the threads don't exist; I couldn't confirm any.
- I found no quantitative survey of Python-specific scanner false-positive rates.

## 2. Practitioner reactions to vendor reachability claims; VEX, CVE funding and CRA as demand drivers

### Takeaway
Practitioner skepticism focuses on false negatives in dynamic code and on vendor-inflated "X% of findings are unexploitable" figures. Even sympathetic analysts frame reachability as "a signal, not a decision". The 2025 CVE funding scare and the CRA's September 2026 reporting obligations raise pressure to justify "not affected" decisions. I found no direct evidence that this pressure has translated into demand for Python reachability tools specifically.

### Cited Findings
- Konvu (vendor, Nov 2025) says vendors promised that unreachable findings could be safely ignored, but argues reachability is "a useful signal; it is not a decision" and that most implementations are conservative and over-mark findings as reachable. I saw this through a search summary only; the page was not fetched. — [Konvu blog](https://konvu.com/blog/reachability-vs-exploitability)
- A product-manager market guide (2025) says SCA vendors "pivoted their marketing to focus on reachability … in a bid to reduce findings and increase perceived value", and names Endor Labs and OX Security as leading with reachability messaging. — [Emily Patterson, Medium](https://emily-patterson.medium.com/a-product-persons-guide-to-the-application-security-market-sca-sscs-sbom-2025-8600b76b46d7)
- Vendor figures go unverified. Claims such as "up to 95% of SCA findings are not exploitable" and an ">85% cut" appear in vendor-sourced articles, and I found no independent check. — [nhimg.org Node.js article](https://nhimg.org/articles/reachability-analysis-is-reshaping-sca-triage-for-nodejs-teams/); [scandog](https://scandog.io/blog/risk-prioritisation/sca-reachability-false-positives)
- Even vendors concede the false-negative risk. Black Duck says reachability "often struggles to accurately resolve call paths" when Java, JavaScript or Python code is loaded or invoked at runtime, which can produce a false sense of security. — [Black Duck blog](https://www.blackduck.com/blog/vulnerability-reachability-in-sca.html)
- Academic view (Veracode, Darius Foo): statically built call graphs produce both false positives and false negatives on real projects, and combining static and dynamic graphs mitigates this. — [arXiv 1909.00973](https://arxiv.org/pdf/1909.00973)
- The compliance objection, HN Feb 2026. mirashii: "almost always isn't good enough". If a tool can't prove reachability, a human must verify it, especially under regulatory deadlines. SahAssar on AI triage: "I'd be weary to trust AI with something like that, especially if I had to assert to a third party". — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- Advisory data is a structural limit. A PyPA advisory-database issue proposes a Python `ecosystem_specific` field for affected functions, following Go's lead, so no Python standard existed when it was filed. An npm symbol-data project measured that "only about one advisory in six names a function at all", and says an advisory with no function data looks the same as one where no function applies. That measurement is npm, not PyPI. — [pypa/advisory-database #149](https://github.com/pypa/advisory-database/issues/149); [npm-vuln-symbols #22](https://github.com/sonukapoor/npm-vuln-symbols/issues/22)
- CVE funding: MITRE warned its CVE contract would expire on 2025-04-16. CISA granted an 11-month extension late on 2025-04-15, running to about March 2026, and the scare led to the CVE Foundation. Separately, the NVD enrichment backlog meant CISA's "vulnrichment" filled gaps. — [The Register 2025-04-16](https://www.theregister.com/2025/04/16/cve_program_funding_save/); [Forrester](https://www.forrester.com/blogs/mitregeddon-averted-but-fragility-in-cve-processes-remain); [SecurityWeek](https://www.securityweek.com/mitre-signals-potential-cve-program-deterioration-as-us-gov-funding-expires/)
- Later coverage says CISA and MITRE renegotiated, reportedly moving CVE to protected budget status. Reported contract value is $57.8M. I could not confirm the March 2026 outcome or its date. — [daily.dev summary](https://app.daily.dev/posts/cve-program-funding-secured-easing-fears-of-repeat-crisis-msccalk7v); [threatbeat](https://threatbeat.com/cve-program-funding-secured-easing-fears-of-repeat-crisis/)
- CRA timeline: Article 14 reporting obligations (24h early warning, 72h notification) apply from 2026-09-11, and full requirements from 2027-12-11. The Commission published implementation guidance with 67 examples on 2026-07-27. Downstream manufacturers are expected to press upstream maintainers for documentation. — [Noze: 24 hours start today](https://www.noze.it/en/insights/cyber-resilience-act-24-hours-start-today/); [Noze: Commission guidance](https://www.noze.it/en/insights/cra-commission-guidance/); [Travers Smith](https://www.traverssmith.com/knowledge/knowledge-container/the-eu-cyber-resilience-acts-vulnerability-and-incident-reporting-requirements-are-now-live/)

### Inferences
- The mirashii/SahAssar objection ("must be provable, must be assertable to a third party") is the one an honest tool has to meet. A conservative `unknown` verdict plus an evidence call path answers it directly. A bare percentage claim does not.
- Because vendors have saturated "95% noise reduction" messaging, an open tool that publishes its false-negative behaviour, not only its reduction rate, stands out from that crowd.
- CRA and the CVE fragility raise the value of documented "not affected" justifications (VEX). That argues for emitting VEX/SARIF, but I found no direct evidence linking CRA to Python reachability demand.

### Gaps
- I found no well-known "reachability is a scam" essay from a named practitioner. The critiques are measured ("signal, not decision"), not dismissive.
- I found no public, independently reported false-negative incident for a named vendor's reachability feature.
- I found no specific VEX debate thread (OpenSSF/CISA). The CRA's treatment of VEX or "not affected" justifications was not found in the guidance excerpts I could access.

## 3. How comparable open-source security tools launched and were adopted

### Takeaway
The tools that won adoption had institutional backing (Google/Go team, PyPA/Trail of Bits, Aqua, Semgrep Inc.), CI integration (a GitHub Action and SARIF) and a credible maintainer. zizmor is the closest single-maintainer analogue: about 7k stars in about 2 years, driven by sponsorship, write-ups from large users and the maintainer's reputation. The space of small Python reachability prototypes is already crowded.

### Cited Findings
- GitHub stars as of 2026-11-16 (via `gh api`): astral-sh/uv 92,007; aquasecurity/trivy 39,403; semgrep/semgrep 17,723; anchore/grype 13,269; google/osv-scanner 11,540 (created 2022-11); zizmorcore/zizmor 7,065 (created 2024-08); pyupio/safety 2,000; pypa/pip-audit 1,404; golang/vuln 536 (a mirror, so stars understate govulncheck's use); SocketDev/socket-cli 339. — [GitHub API, e.g. google/osv-scanner](https://github.com/google/osv-scanner); [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor); [pypa/pip-audit](https://github.com/pypa/pip-audit)
- OSV-Scanner launched about 2022-12-13 as the frontend to OSV.dev. Coverage was descriptive and favourable, and Google's launch roadmap promised call-graph analysis for function-level vulnerability data. — [The Hacker News 2022-12](https://thehackernews.com/2022/12/google-launches-largest-distributed.html); [InfoQ](https://www.infoq.com/news/2022/12/google-osv-scanner/)
- zizmor (William Woodruff) grew out of Homebrew CI security needs and emits SARIF. Grafana Labs adopted and sponsored it after a security incident (2025-06), Packagist wrote up its adoption, and Thoughtworks put it on its Technology Radar. — [Grafana blog 2025-06](https://grafana.com/blog/2025/06/25/how-to-detect-vulnerable-github-actions-at-scale-with-zizmor/); [Packagist blog](https://blog.packagist.com/securing-our-github-actions-workflows-with-zizmor/); [Thoughtworks Radar](https://www.thoughtworks.com/radar/tools/zizmor); [opensourcesecurity.io podcast 2025-05](https://opensourcesecurity.io/2025/2025-05-securing-github-actions-william-woodruff/)
- pip-audit lives under the PyPA org. Per a 2026 comparison it has no native SARIF output, while `uv audit` offers text, JSON and SARIF. — [pypa/pip-audit](https://github.com/pypa/pip-audit); [DEV: uv audit vs pip-audit](https://dev.to/curioustore_48788631d0e2e/uv-audit-vs-pip-audit-and-a-gate-narrower-than-it-looks-30nf)
- Govulncheck is adopted on its reputation for symbol-level precision. Valsorda's essay shows it skipping a notification because "the vulnerable symbol" was not reachable via an indirect dependency. — [words.filippo.io/dependabot](https://words.filippo.io/dependabot/)
- There is already a long tail of small Python reachability tools. reachable-cve on PyPI is call-graph based and scores against CVSS/EPSS/KEV. AkashDeore15/reachable gives reachable / not-reachable / indeterminate and "never a silent 'safe'", using `ast`. reachvex emits OpenVEX/CycloneDX VEX. Others are vuln-reachability-analyzer (OSV + BFS/DFS) and ProveItReachable (an LLM loop plus sandbox proofs). The PyXray research paper does cross-language Python/native call graphs, and an arXiv paper (2603.18693, Mar 2026) covers cross-ecosystem vulnerability analysis for Python apps. These descriptions come from search summaries and READMEs; I did not verify maturity. — [reachable-cve PyPI](https://pypi.org/project/reachable-cve/); [AkashDeore15/reachable](https://github.com/AkashDeore15/reachable); [GitHub topic reachability-analysis (Python)](https://github.com/topics/reachability-analysis?l=python); [ProveItReachable](https://github.com/jegadeesh17/ProveItReachable); [PyXray (ACM)](https://dl.acm.org/doi/10.1145/3744916.3764555); [arXiv 2603.18693](https://arxiv.org/html/2603.18693v1)

### Inferences
- The gap is not "nobody has tried Python reachability". Many have tried, mostly as prototypes. The open gap is a trustworthy, maintained, benchmarked tool with CI integration. The differentiators are evidence quality, published methodology and distribution (GitHub Action/SARIF), not the idea itself.
- Single-maintainer tools can gain traction (zizmor), but zizmor had a maintainer with prior credibility (pip-audit, Trail of Bits) and early adopters who wrote about it publicly.

### Gaps
- I did not find Show HN posts or HN reception data for govulncheck, OSV-Scanner, pip-audit, zizmor, Trivy or Socket CLI. Launch-reception claims for these remain unsourced.
- I found no adoption metrics beyond stars, such as Action usage or PyPI downloads.
- Socket's and Semgrep's Python reachability features were not researched in depth.

## 4. Does Python's dynamism make practitioners doubt static Python reachability?

### Takeaway
Yes, and the doubt comes up immediately. In the Feb 2026 HN thread, the first reply on "govulncheck for Python?" was "these languages are simply too dynamic". The pip-audit maintainer (William Woodruff, now at Astral) pushed back: most non-obfuscated Python is effectively static, dynamic `importlib` is the real gap, and computed `getattr` should taint conservatively. The debate is about whether the tool is good enough for the median codebase versus provably sound, which favours a tool that answers `unknown` explicitly.

### Cited Findings
- mirashii (HN, ~Feb 2026), on whether a govulncheck equivalent could exist for npm/Python: "There never could be, these languages are simply too dynamic." — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- woodruffw (pip-audit maintainer) in reply: "most non-obfuscated Python is essentially static in terms of callgraph/reachability". He also wrote that the bigger problem is "_encoding_ vulnerable API information", and that "the useful question is whether it's good enough for the median Python codebase", by analogy to Python static typing. — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- caned reviewed a PyTorch/llama venv and found many imports gated by control flow or non-constant names. woodruffw replied that control-flow-gated imports "are still statically observable" and that fully dynamic `importlib` imports are the real gap. — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- 1718627440: "Idiomatic Python often branches on getattr … really hard to analyze from the outside." woodruffw disputed that this is idiomatic in modern Python and suggested treating the parent object of a computed getattr as tainted, which is less precise but better than flagging the whole dependency. — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- danudey: type hints can narrow possible paths. Chris_Newton: "Presumably there is still a possibility of false negatives with this approach". — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- Vendors repeat the doubt. o3.security cites Python duck typing as making static tracing harder and recommends runtime confirmation. An nhimg guide warns about reflection and dispatch in frameworks. — [o3.security](https://o3.security/blog/what-is-reachability-analysis); [nhimg guide](https://nhimg.org/reachability-analysis-guide)
- Astral's uv audit roadmap lists future "finding precision" via `uv`/`ty` static source and reachability analysis. Python tooling leaders therefore treat static Python reachability as feasible. — [Astral blog 2026-06-08](https://astral.sh/blog/uv-audit)

### Inferences
- A pitch should take on the dynamism objection directly. Name what degrades to `unknown` (computed getattr, eval/exec, dynamic importlib, framework callback registration) and show a measured rate, rather than claiming soundness.
- Woodruff's "taint the parent and degrade conservatively" proposal matches a conservative-`unknown` design. Citing that line of argument aligns the tool with a respected Python security voice without claiming endorsement.

### Gaps
- I found no PyCon, BSides or OWASP talk specifically on static Python reachability for SCA.
- I found no Django/Flask/FastAPI-specific practitioner discussion of entrypoint detection for reachability.

## 5. What makes security people trust or distrust a new tool

### Takeaway
The explicit statements I found favour provable or assertable evidence, local or deterministic operation, and honesty about uncertainty. LLM-in-the-loop triage meets open distrust, both for compliance reasons and because of the 2024-2026 "AI slop" wave in security reports. Vendor-style percentage claims without methodology are discounted. I found few explicit practitioner statements on SARIF/VEX or on single-maintainer risk.

### Cited Findings
- On LLMs in triage, SahAssar (HN, ~Feb 2026): "I'd be weary to trust AI with something like that, especially if I had to assert to a third party". — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- On provability, mirashii: if a tool can't prove reachability, a human must verify it, and "almost always isn't good enough" under regulatory deadlines. — [HN 47094192](https://news.ycombinator.com/item?id=47094192)
- The AI-slop backlash colours trust in LLM security output. curl's Daniel Stenberg has complained since Jan 2024, and the volume of AI slop reports reportedly hit 8x in mid-2025. curl closed its bug bounty in Jan 2026. At FOSDEM 2026 Stenberg said the real-flaw rate fell from about 1 in 6 to about 1 in 20-30. Seth Larson (PSF) raised the same problem in the Python ecosystem (Dec 2024). Later, Stenberg reportedly said AI-assisted reports had become largely good, so the distrust is of unverified AI output rather than AI per se. — [The Register 2024-12-10](https://www.theregister.com/2024/12/10/ai_slop_bug_reports/); [The Register 2025-05-07](https://www.theregister.com/2025/05/07/curl_ai_bug_reports/); [The New Stack: curl ends bug bounties](https://thenewstack.io/drowning-in-ai-slop-reports-curl-ends-bug-bounties/); [The New Stack: Stenberg](https://thenewstack.io/curls-daniel-stenberg-ai-is-ddosing-open-source-and-fixing-its-bugs/)
- Unconfirmed: secondary write-ups claim curl stopped accepting security reports in July 2026. I found no primary source. — [pinggy.io](https://pinggy.io/blog/curl_ai_slop_summer_of_bliss/)
- Privacy and local operation matter. A 2026 review notes that `uv audit` sends every package name to OSV unfiltered, so internal package names can leave the organization, and it recommends "Reporting is safer than blocking." — [DEV: uv audit vs pip-audit](https://dev.to/curioustore_48788631d0e2e/uv-audit-vs-pip-audit-and-a-gate-narrower-than-it-looks-30nf)
- Unverified vendor percentages are discounted. Even the search-surfaced analyses flag "95%"/"85%" claims as vendor-reported with no independent check. — [scandog](https://scandog.io/blog/risk-prioritisation/sca-reachability-false-positives); [Konvu](https://konvu.com/blog/reachability-vs-exploitability)
- Adoption signals for a trusted tool, from the zizmor case: SARIF output, adoption write-ups by known organizations (Grafana, Packagist), corporate sponsorship and inclusion in Thoughtworks Radar. — [Grafana](https://grafana.com/blog/2025/06/25/how-to-detect-vulnerable-github-actions-at-scale-with-zizmor/); [Thoughtworks](https://www.thoughtworks.com/radar/tools/zizmor)
- A competing prototype advertises the same trust posture, "never a silent 'safe'". Conservative verdicts are becoming table stakes rather than a differentiator. — [AkashDeore15/reachable](https://github.com/AkashDeore15/reachable)

### Inferences
- An honest headline should lead with the static, no-key, local mode and evidence paths, and present the LLM agent as optional and off by default. Leading with the LLM would trip both the compliance objection and the AI-slop reflex.
- An "X% noise reduction" headline would be discounted. A reproducible benchmark that reports false `not_reachable` (the dangerous error) alongside the reduction rate is the credible alternative.

### Gaps
- I found no survey or explicit practitioner statements on single-maintainer risk, release cadence or SARIF/VEX as trust criteria. These are plausible but unsourced in this research.
- I found no OpenSSF Scorecard-style guidance tied specifically to trusting new security CLIs.

## 6. Are uv / pip / PyPA adding native vulnerability auditing (uv audit, PEP 751)?

### Takeaway
Yes. Astral shipped `uv audit` in preview on 2026-06-08, positioned as "a uv-native alternative to pip-audit". It is OSV-backed, outputs SARIF/JSON, and produced findings identical to pip-audit's in an independent test. Its published roadmap includes reachability-based precision via `uv` plus `ty`. This is the most important landscape risk: the dominant Python package manager has publicly said it intends to add reachability.

### Cited Findings
- `uv audit` and an opt-in install-time malware check (`UV_MALWARE_CHECK=1`, which queries OSV MAL advisories) were announced 2026-06-08 by William Woodruff. Both are preview: "considered unstable and there may be breaking changes". Astral claims it is 4-10x faster than pip-audit, with a footnote that a primed pip-audit cache narrows the gap. — [Astral blog](https://astral.sh/blog/uv-audit)
- The Astral roadmap includes vulnerability-aware resolution, `uv add` flagging only newly added dependencies, more backends (PYSEC, ecosyste.ms), improved "finding precision" by integrating `uv`/`ty` with static source and reachability analysis, and support for `requirements.txt` and PEP 751 `pylock.toml`, which uv audit does not yet support. — [Astral blog](https://astral.sh/blog/uv-audit)
- Independent test (measured 2026-06-20, uv 0.11.23): uv audit and pip-audit returned the same 79 unique IDs, with zero symmetric difference. Timings were about 0.8s vs about 16s, which is not a controlled benchmark. uv audit offers text/JSON/SARIF. Limitations: no yank detection, a PyPI-only malware check, package-name leakage to OSV, and a risky `--ignore-until-fixed` flag. — [DEV / var.gg](https://dev.to/curioustore_48788631d0e2e/uv-audit-vs-pip-audit-and-a-gate-narrower-than-it-looks-30nf)
- uv 0.10.12+ includes `uv audit` against OSV. — [gihyo.jp 2026-06](https://gihyo.jp/article/2026/06/uv-audit-preview); [pydevtools handbook](https://pydevtools.com/handbook/how-to/how-to-scan-python-dependencies-for-vulnerabilities/)
- Unverified: one source says OpenAI acquired Astral in March 2026. I did not confirm this against a primary source. — [search summary referencing byteiota](https://byteiota.com/uv-audit-python-supply-chain-defense/)

### Inferences
- Package-level auditing is becoming commoditized and bundled into uv. A standalone tool's room is in what uv audit does not yet do: symbol-level reachability with evidence paths, conservative `unknown`, and VEX-style justifications. That room has a visible closing risk if Astral ships its reachability roadmap item. An honest pitch might position the tool as complementary, consuming `uv audit`/pip-audit/OSV output and adding a reachability verdict, rather than as a replacement.
- woodruffw's HN point that encoding vulnerable-API data is the bigger problem applies to Astral too. Whoever builds Python reachability needs a per-advisory symbol source, which is a shared bottleneck and a possible point of collaboration (e.g. pypa/advisory-database #149).

### Gaps
- I did not find pip or PyPA plans for native auditing beyond pip-audit, or PEP 751 `pylock.toml` adoption statistics.
- I did not verify a timeline or design for Astral's reachability work beyond the roadmap bullet.
