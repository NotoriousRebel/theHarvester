# File inventory

Byte sizes use the synchronized Git blobs and the proposed audit tree. Counts distinguish code restatements (R), enforceable claims (E) and judgment (J). The exposure column covers all nine trials. The adjacent JSONL files locate claims and human-facing sections by baseline line number.

| File | Original bytes | Proposed bytes | R | E | J | Exposure |
|---|---:|---:|---:|---:|---:|---|
| `.git-blame-ignore-revs` | 41 | 41 | 0 | 0 | 0 | shared file outside treatment |
| `.gitattributes` | 273 | 273 | 0 | 0 | 0 | shared file outside treatment |
| `.github/FUNDING.yml` | 127 | 127 | 0 | 0 | 0 | shared file outside treatment |
| `.github/ISSUE_TEMPLATE/bug_report.yml` | 3,166 | 3,166 | 3 | 8 | 2 | no content returned |
| `.github/ISSUE_TEMPLATE/config.yml` | 247 | 247 | 0 | 1 | 1 | no content returned |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | 1,994 | 1,994 | 1 | 5 | 4 | no content returned |
| `.github/workflows/harvestview-e2e.yml` | 1,844 | 1,844 | 0 | 0 | 0 | shared file outside treatment |
| `.github/workflows/scorecards.yml` | 1,503 | 1,503 | 0 | 0 | 0 | shared file outside treatment |
| `.github/zizmor.yml` | 197 | 197 | 1 | 0 | 0 | shared file outside treatment |
| `.gitignore` | 1,421 | 1,421 | 2 | 0 | 0 | shared file outside treatment |
| `.python-version` | 5 | 5 | 0 | 0 | 0 | shared file outside treatment |
| `AGENTS.md` | 4,159 | 234 | 8 | 3 | 9 | explicit range read |
| `CHANGELOG.md` | 33,699 | 33,699 | 2 | 0 | 0 | search snippets only |
| `CODING_STANDARDS.md` | 8,426 | 0 | 8 | 0 | 14 | explicit range read |
| `CONTRIBUTING.md` | 7,583 | 5,106 | 10 | 5 | 14 | explicit range read |
| `DESIGN.md` | 4,176 | 1,867 | 6 | 5 | 4 | no content returned |
| `GLOSSARY.md` | 17,169 | 8,537 | 35 | 2 | 5 | explicit range read |
| `LICENSE` | 17,337 | 17,337 | 0 | 0 | 0 | shared file outside treatment |
| `PRODUCT.md` | 1,604 | 1,168 | 9 | 0 | 5 | no content returned |
| `README.md` | 26,945 | 26,945 | 15 | 0 | 10 | search snippets only |
| `README/LICENSES` | 640 | 640 | 0 | 0 | 0 | shared file outside treatment |
| `SECURITY.md` | 1,953 | 1,985 | 0 | 0 | 14 | no content returned |
| `docs/adr/0003-run-worker-lifecycle.md` | 2,941 | 976 | 5 | 0 | 4 | explicit range read |
| `docs/adr/0004-keep-network-evidence-typed-and-external.md` | 2,422 | 981 | 4 | 0 | 2 | no content returned |
| `docs/adr/0005-persist-asn-organization-attribution-as-sourced-evidence.md` | 1,376 | 700 | 3 | 0 | 1 | no content returned |
| `docs/adr/0006-schedule-finite-runs-through-a-private-control-plane.md` | 1,090 | 593 | 2 | 0 | 1 | no content returned |
| `docs/adr/0007-keep-operator-hostname-as-exact-scope.md` | 1,537 | 603 | 1 | 0 | 2 | explicit range read |
| `docs/adr/0008-fail-closed-when-explicit-proxy-mode-is-unavailable.md` | 1,461 | 585 | 1 | 0 | 1 | no content returned |
| `docs/adr/0009-scope-proxy-mode-to-http-transport.md` | 602 | 318 | 1 | 0 | 1 | no content returned |
| `docs/adr/0010-own-api-background-state-in-the-app-lifespan.md` | 3,044 | 831 | 4 | 0 | 3 | no content returned |
| `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md` | 2,875 | 1,117 | 8 | 0 | 1 | no content returned |
| `docs/adr/0012-preserve-discovery-coverage-and-evidence.md` | 3,211 | 1,279 | 11 | 0 | 1 | explicit range read |
| `docs/adr/0013-keep-discovery-and-target-transport-bounded.md` | 1,608 | 586 | 3 | 0 | 1 | no content returned |
| `docs/adr/0014-bound-worker-recovery-and-process-output.md` | 982 | 497 | 3 | 0 | 0 | no content returned |
| `docs/adr/0015-preserve-legacy-python-enumeration-interfaces.md` | 687 | 499 | 2 | 0 | 0 | no content returned |
| `docs/adr/0016-pin-takeover-rule-revisions-and-preserve-evidence.md` | 660 | 586 | 2 | 1 | 1 | no content returned |
| `docs/adr/0017-keep-http-session-policy-with-the-session-owner.md` | 725 | 504 | 2 | 0 | 0 | no content returned |
| `docs/adr/0018-use-a-conservative-email-extraction-pattern.md` | 361 | 295 | 1 | 0 | 1 | no content returned |
| `docs/adr/0019-normalize-hostname-candidates-before-recursive-dns.md` | 388 | 259 | 1 | 0 | 0 | no content returned |
| `docs/adr/0020-keep-ci-security-checks-reproducible.md` | 792 | 822 | 3 | 0 | 1 | no content returned |
| `docs/adr/0021-preserve-repository-history-and-shared-design-inputs.md` | 418 | 441 | 2 | 0 | 0 | no content returned |
| `docs/adr/0022-count-distinct-links-in-specstream-results.md` | 772 | 506 | 2 | 0 | 0 | no content returned |
| `docs/agents/domain.md` | 967 | 0 | 1 | 0 | 2 | explicit range read |
| `docs/agents/issue-tracker.md` | 4,880 | 0 | 0 | 4 | 5 | no content returned |
| `docs/agents/triage-labels.md` | 1,090 | 0 | 0 | 1 | 1 | no content returned |
| `docs/architecture.md` | 6,919 | 3,343 | 20 | 1 | 9 | explicit range read |
| `docs/coding-standards-research.md` | 10,909 | 0 | 3 | 0 | 7 | no content returned |
| `docs/context-glossary-research.md` | 4,396 | 0 | 2 | 0 | 4 | no content returned |
| `docs/images/harvestview-architecture.html` | 9,201 | 9,201 | 0 | 0 | 0 | no content returned |
| `docs/images/harvestview-architecture.svg` | 8,789 | 8,789 | 0 | 0 | 0 | no content returned |
| `docs/images/run-evidence-architecture.html` | 7,677 | 7,677 | 0 | 0 | 0 | no content returned |
| `docs/images/run-evidence-architecture.svg` | 7,261 | 7,261 | 0 | 0 | 0 | no content returned |
| `docs/images/vhost-classifier.svg` | 9,175 | 9,175 | 0 | 0 | 0 | no content returned |
| `docs/images/vhost-sweep-overview.svg` | 6,495 | 6,495 | 0 | 0 | 0 | no content returned |
| `docs/wiki/Configuration-and-API-Keys.md` | 9,976 | 9,976 | 5 | 0 | 4 | no content returned |
| `docs/wiki/Contributing-and-Security.md` | 835 | 835 | 5 | 0 | 0 | no content returned |
| `docs/wiki/Home.md` | 2,094 | 2,094 | 4 | 0 | 0 | no content returned |
| `docs/wiki/How-to-add-a-new-module.md` | 6,342 | 4,250 | 21 | 20 | 19 | no content returned |
| `docs/wiki/Installation.md` | 4,542 | 4,542 | 1 | 0 | 0 | no content returned |
| `docs/wiki/Moving-from-4.11-to-5.0.md` | 15,829 | 15,829 | 5 | 0 | 2 | search snippets only |
| `docs/wiki/Operator-Workflows.md` | 7,154 | 7,154 | 2 | 0 | 1 | no content returned |
| `docs/wiki/Quick-Start.md` | 2,171 | 2,171 | 1 | 0 | 0 | no content returned |
| `docs/wiki/Responsible-Use-and-Scope.md` | 4,383 | 4,383 | 4 | 0 | 13 | no content returned |
| `docs/wiki/Rest-API.md` | 17,311 | 17,311 | 3 | 0 | 1 | no content returned |
| `docs/wiki/Results-and-Local-Data.md` | 23,255 | 23,255 | 7 | 0 | 5 | explicit range read |
| `docs/wiki/Roadmap.md` | 584 | 584 | 0 | 0 | 0 | no content returned |
| `docs/wiki/Troubleshooting.md` | 4,501 | 4,501 | 3 | 0 | 5 | no content returned |
| `docs/wiki/Virtual-Host-Discovery.md` | 15,167 | 15,167 | 3 | 0 | 1 | no content returned |
| `docs/wiki/_Footer.md` | 569 | 569 | 0 | 0 | 0 | no content returned |
| `docs/wiki/_Sidebar.md` | 784 | 784 | 0 | 0 | 0 | no content returned |
