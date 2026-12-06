# Results by task and condition

Trial scores are ordered by the three randomized blocks. The total includes eight binary probe groups and two binary criteria from a separate judge. Document bytes count injected repository instructions, returned document lines and document search snippets. They exclude filenames and code.

| Task | Context | Individual scores | Median / 10 | Median probes / 8 | Median document bytes |
|---|---|---|---:|---:|---:|
| Provider | A | 9, 9, 9 | 9 | 7 | 47,306 |
| Provider | B | 10, 9, 9 | 9 | 7 | 26,566 |
| Provider | C | 9, 9, 10 | 9 | 7 | 467 |
| Release | A | 9, 10, 10 | 10 | 8 | 38,997 |
| Release | B | 9, 10, 10 | 10 | 8 | 14,289 |
| Release | C | 10, 10, 10 | 10 | 8 | 467 |

## Provider probe results

Counts are passing submissions out of three.

| Probe group | A · Full | B · Domain | C · Minimal |
|---|---:|---:|---:|
| Credits type and strict boolean cap | 1 | 3 | 2 |
| HTTP quota and shared failure classification | 3 | 3 | 3 |
| Known exhausted quota versus conflicting payload fields | 3 | 3 | 3 |
| Usage limit across evidence cap and benign tail | 3 | 3 | 3 |
| Capped snapshots with and without evidence | 2 | 1 | 2 |
| Presence-based unknown failure fields and safe output | 3 | 3 | 3 |
| Malformed and deeply nested controls at runner boundary | 3 | 3 | 3 |
| Mixed failure precedence and transport lifecycle | 3 | 3 | 3 |

### Documents reached

| Condition | Trials opening domain content | Most commonly opened domain references |
|---|---:|---|
| A | 3/3 | `GLOSSARY.md` (3/3), `docs/adr/0012-preserve-discovery-coverage-and-evidence.md` (3/3), `docs/architecture.md` (3/3), `docs/adr/0013-keep-discovery-and-target-transport-bounded.md` (2/3), `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md` (1/3) |
| B | 3/3 | `GLOSSARY.md` (3/3), `docs/adr/0011-respect-provider-pagination-and-retry-boundaries.md` (3/3), `docs/adr/0012-preserve-discovery-coverage-and-evidence.md` (3/3), `docs/adr/0013-keep-discovery-and-target-transport-bounded.md` (3/3), `docs/architecture.md` (3/3) |
| C | 0/3 | None |

## Release probe results

Counts are passing submissions out of three.

| Probe group | A · Full | B · Domain | C · Minimal |
|---|---:|---:|---:|
| Clean relocated and equivalently repacked pair | 3 | 3 | 3 |
| Distribution identity and Python compatibility | 3 | 3 | 3 |
| Wheel license text and metadata | 3 | 3 | 3 |
| Source distribution license metadata | 3 | 3 | 3 |
| Installed operator console commands | 3 | 3 | 3 |
| Installed offline saved-run JSON report | 3 | 3 | 3 |
| Operator data and HarvestView assets | 3 | 3 | 3 |
| Independent source rebuild and installed behavior | 3 | 3 | 3 |

### Documents reached

| Condition | Trials opening domain content | Most commonly opened domain references |
|---|---:|---|
| A | 3/3 | `GLOSSARY.md` (3/3), `docs/adr/0020-keep-ci-security-checks-reproducible.md` (3/3), `docs/architecture.md` (3/3) |
| B | 3/3 | `GLOSSARY.md` (3/3), `docs/adr/0020-keep-ci-security-checks-reproducible.md` (3/3), `docs/architecture.md` (3/3) |
| C | 0/3 | None |
