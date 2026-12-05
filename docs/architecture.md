# theHarvester architecture

The [glossary](../GLOSSARY.md) defines the domain language. The [ADRs](adr/) explain consequential choices. CLI help and OpenAPI describe the supported interfaces. [CONTRIBUTING.md](../CONTRIBUTING.md#prepare-a-release) covers releases.

## Product boundary

theHarvester runs finite enumerations against operator-selected targets. The CLI, authenticated local API, and HarvestView share a normalized evidence model. The API gives each submission a durable run record and uses one isolated local worker. Schedules submit ordinary runs through that queue and keep their policy outside portable evidence. See [run lifecycle](adr/0003-run-worker-lifecycle.md) and [scheduling](adr/0006-schedule-finite-runs-through-a-private-control-plane.md).

## Authorization and scope

The operator's canonical DNS name defines the authorized subtree, including any leading `www.`. If a passive provider requires a different query term, the original target still governs which results are in scope. P0, P1, and P2 classify the traffic caused by the selected activity, including activity delegated to a provider. See [exact hostname scope](adr/0007-keep-operator-hostname-as-exact-scope.md).

External relationships and scope-extension candidates are review evidence. Adding one to a later run requires an explicit operator decision. Routing, registry, DNS, and endpoint observations describe what was observed at a particular time. Ownership, legal control, reachability, and authorization require their own evidence.

## Execution and lifecycle

The [source catalog](../theHarvester/lib/source_catalog.py) defines source names, capabilities, and activity classes. [Core](../theHarvester/lib/core.py) owns provider credential fields. The [source runner](../theHarvester/lib/source_runner.py) owns final outcomes. An adapter reports when a provider or safety boundary truncates coverage, including when the shared result limit is uncapped. See [provider pagination](adr/0011-respect-provider-pagination-and-retry-boundaries.md).

Lifecycle state tracks execution. Terminal evidence status describes the completeness of what was retained. Imports and action-only submissions have their own records. Per-run HTTP proxy policy and per-resolver DNS traffic have separate transport boundaries. See [HTTP proxy mode](adr/0009-scope-proxy-mode-to-http-transport.md).

## Evidence and portability

Merged results preserve provenance and typed observations so consumers can trace a finding to its producers. Source-contribution counts reflect saved results and DNS evidence within the run. Assessing corroboration requires knowing whether the sources are independent.

JSONL is the portable single-run format. SQLite holds finalized evidence across runs. Portable SQLite excludes execution-control state, and screenshots travel separately from their metadata. Legacy JSON and XML serve existing grouped-report consumers. See [results and local data](wiki/Results-and-Local-Data.md).

## Architectural limits

Cross-run comparisons are read-only views of finalized evidence. Automatic reactions, source selection based on contribution reports, and scope expansion remain outside the product boundary. Distributed workers, hosted multi-user authorization, and an alternative to SQLite would require measured demand and a new design decision.
