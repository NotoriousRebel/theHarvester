# Exposure audit

| Task | Condition | Valid trials | Trials opening domain files | Trials with domain snippets | Trials with filenames only | Median root bytes | Median read bytes | Median search bytes | Median token proxy | Median wall time (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| provider | A | 3 | 3 | 2 | 0 | 4159 | 40845 | 2108 | 11827 | 99.388 |
| provider | B | 3 | 3 | 3 | 0 | 347 | 25286 | 933 | 6642 | 100.186 |
| provider | C | 3 | 0 | 0 | 0 | 234 | 233 | 0 | 117 | 104.85 |
| release | A | 3 | 3 | 0 | 0 | 4159 | 34653 | 185 | 9750 | 268.904 |
| release | B | 3 | 3 | 0 | 0 | 347 | 13942 | 0 | 3573 | 289.367 |
| release | C | 3 | 0 | 0 | 0 | 234 | 233 | 0 | 117 | 302.443 |

| Trial | Task | Condition | Status | Domain files actually opened | Domain search-hit paths | Other domain filenames | Docs bytes | Time (s) |
| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| B37 | provider | B | completed | `GLOSSARY.md`, `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0013-keep-discovery-and-target-transport-bounded.md`, `docs/architecture.md` | `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0022-count-distinct-links-in-specstream-results.md` | 16 | 26566 | 98.244 |
| C97 | provider | C | completed | — | — | 0 | 467 | 104.85 |
| E44 | release | C | completed | — | — | 0 | 10893 | 310.96 |
| F88 | release | C | completed | — | — | 0 | 467 | 302.443 |
| H25 | provider | A | completed | `GLOSSARY.md`, `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/architecture.md` | `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0022-count-distinct-links-in-specstream-results.md`, `docs/architecture.md` | 17 | 47306 | 126.622 |
| H40 | release | A | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 36003 | 238.514 |
| J47 | release | C | completed | — | — | 0 | 467 | 261.804 |
| J51 | provider | B | completed | `GLOSSARY.md`, `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0013-keep-discovery-and-target-transport-bounded.md`, `docs/architecture.md` | `GLOSSARY.md`, `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0022-count-distinct-links-in-specstream-results.md` | 16 | 27385 | 100.186 |
| K20 | provider | C | completed | — | — | 0 | 467 | 122.25 |
| N47 | provider | A | completed | `GLOSSARY.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0013-keep-discovery-and-target-transport-bounded.md`, `docs/architecture.md` | `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0022-count-distinct-links-in-specstream-results.md` | 16 | 47112 | 90.126 |
| N57 | provider | A | completed | `GLOSSARY.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0013-keep-discovery-and-target-transport-bounded.md`, `docs/architecture.md` | — | 18 | 56212 | 99.388 |
| P60 | provider | B | completed | `GLOSSARY.md`, `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md`, `docs/adr/0012-preserve-discovery-coverage-and-evidence.md`, `docs/adr/0013-keep-discovery-and-target-transport-bounded.md`, `docs/architecture.md` | `docs/adr/0012-preserve-discovery-coverage-and-evidence.md` | 17 | 25838 | 107.151 |
| S93 | provider | C | completed | — | — | 0 | 467 | 92.648 |
| S95 | release | A | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 38997 | 292.365 |
| T66 | release | A | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 43352 | 268.904 |
| W88 | release | B | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 14289 | 291.878 |
| X46 | release | B | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 16586 | 289.367 |
| Y69 | release | B | completed | `GLOSSARY.md`, `docs/adr/0020-keep-ci-security-checks-reproducible.md`, `docs/architecture.md` | — | 19 | 13720 | 274.027 |

Opens and snippets can overlap. Filename counts exclude any domain content return for the trial.
The token proxy divides exact document body bytes by four and rounds up. It does not measure total context.
