# theHarvester domain glossary

Shared language for authorized enumeration, evidence, and saved-run analysis. The [architecture guide](docs/architecture.md) describes product boundaries. The [ADRs](docs/adr/) record design decisions.

- [Targets and activity](#targets-and-activity)
- [Runs and schedules](#runs-and-schedules)
- [Results and provenance](#results-and-provenance)
- [DNS evidence](#dns-evidence)
- [Network relationships](#network-relationships)
- [Saved evidence and reports](#saved-evidence-and-reports)
- [Hostname comparisons](#hostname-comparisons)

## Targets and activity

- **Enumeration target** — The operator-supplied identifier for one run. Depending on the selected activity it can be a DNS name, IP address, ASN, CIDR, or exact company query.
- **In-scope candidate** — A normalized name with discovery evidence inside the authorized boundary. DNS validation can establish whether it qualifies as currently addressable.
- **Scope-extension candidate** — An out-of-scope entity with evidence of possible relevance. It can inform a separate operator decision about future scope.
- **External relationship evidence** — An observation about an out-of-scope entity referenced by an in-scope result, such as a CNAME destination.
- **Explicit network pivot** — An operator-supplied ASN, IP address, or CIDR selected for passive routing enrichment. Associated prefixes and origins are external relationship evidence.
- **P0 passive collection** — Querying an existing provider or dataset without causing traffic to the target.
- **P1 DNS interaction** — Querying DNS about the authorized scope, including resolution, PTR queries, wildcard controls, and recursive discovery.
- **P2 direct interaction** — Contacting a target endpoint directly or having a provider contact it. Examples include HTTP and TLS probes, screenshots, and port scans.
- **HTTP proxy mode** — The policy requiring supported HTTP(S) requests to use a configured proxy. DNS uses its separately selected resolver vantages.

## Runs and schedules

- **Enumeration run** — One finite execution with an explicit target and selected options.
- **Run record** — A durable record that begins at submission or import and uses one stable ID for lifecycle, authorized options, and retained evidence.
- **HarvestView** — The local browser workspace for submitting and reviewing runs and managing schedules.
- **Source execution** — One attempt by a canonical discovery source within a run, with its own outcome.
- **Lifecycle status** — The run record's execution state, from queue through termination.
- **Terminal evidence status** — The completeness of a run's retained evidence, including partial evidence from an interrupted execution.
- **Cancellation request** — The operator's recorded intent to prevent an execution from starting or to stop it.
- **Action-only run** — A separately submitted run with a selected action, an explicit target, and zero discovery sources.
- **Run schedule** — A durable plan for targets, run options, recurrence, and overlap, separate from its evidence.
- **Scheduled occurrence** — A single due time with at most one run per scheduled target.
- **Dispatch reservation** — The saved run ID for one occurrence and target, reused if dispatch is retried.
- **Overlap policy** — The choice to skip a due occurrence or queue it behind a prior active batch.

## Results and provenance

- **Discovery observation** — A source assertion about one normalized entity within a run.
- **Merged result** — The canonical entity formed by merging duplicate results and preserving distinct observations and their origins.
- **Hostname result** — A merged DNS name. It can represent the target itself, a subordinate name, or a name with no DNS validation.
- **IP result** — A merged canonical IPv4 or IPv6 address.
- **URL result** — A merged URL with source or action provenance.
- **Virtual-host observation** — Differential endpoint evidence attached to a hostname result.
- **Normalized evidence** — Relevant provider-independent fields such as an entity, producer, time, and derivation.
- **Raw provider payload** — The original response, which can contain unused, sensitive, or redistribution-restricted fields.
- **Source capability** — A result kind a source can contribute. An individual execution can yield zero results.
- **Capability selection** — A request for sources with any selected capability. Explicit source choices can be combined with it.
- **Source family** — Sources that depend on the same dataset or collection mechanism. Their individual credit can be preserved while assessing corroboration separately.

## DNS evidence

- **Currently addressable subdomain** — An in-scope subdomain with resolver consensus for A or AAAA evidence, including a permitted CNAME chain, whose answer is distinguishable from wildcard controls.
- **Secondary subdomain evidence** — An in-scope name retained by DNS validation outside the currently addressable count, for example a dangling alias or a resolver-disputed candidate.
- **Synthetic wildcard-control probe** — A DNS query for a deliberately invented name inside scope. Its answers help classify discovered names.
- **Resolver consensus** — Agreement that a candidate has address evidence or lacks it. The current validator requires two of three distinct vantages for either conclusion, with wildcard matching checked separately. Positive answers can contain different addresses.
- **Wildcard-indistinguishable** — A candidate whose DNS records match a learned wildcard signature at the closest applicable depth.
- **Resolver-disputed** — The outcome when validation cannot establish either positive or negative consensus, including when its query budget runs out.
- **DNS validation observation** — One resolver vantage's time-bound evidence about a candidate.
- **Retained resolution evidence** — What a finalized run retained for a hostname: a positive answer, a completed resolution check with no positive answer retained, or no recorded completed check.

## Network relationships

- **Network prefix result** — A canonical IPv4 or IPv6 CIDR retained as external relationship evidence.
- **ASN organization attribution** — A producer's time-bound ASN organization label linked to a hostname or IP result. Labels can differ across producers.
- **Observed route origin** — A provider's time-bound assertion that one ASN originates one prefix.
- **BGP route observation** — A collector and peer's route view with peer address, peer ASN, AS path, and communities.
- **RPKI validation observation** — A time-bound route-origin authorization state for an ASN and prefix: valid, invalid, or not found.

## Saved evidence and reports

- **Imported run** — A run record created from an existing result without executing enumeration.
- **Finalized evidence record** — A stable, portable evidence record, including the outcomes and provenance available from complete, partial, or failed enumeration.
- **JSONL run interchange** — The streamable representation of one finalized evidence record.
- **Portable SQLite export** — A validated database of finalized evidence with its original run IDs.
- **Source contribution** — The reported, unique, and shared results attributed to one source within a run, including counts based on retained DNS evidence.
- **Source contribution report scope** — One run, the runs for one canonical target, or all stored targets by explicit choice.
- **One-source hostname** — A hostname attributed to exactly one canonical source in a particular run.

## Hostname comparisons

- **Compared source list** — The canonical sources represented by executions within one run, regardless of outcome.
- **Comparable previous run** — The latest earlier finalized run for the same canonical target and compared source list.
- **Hostname comparison** — A read-only comparison of saved hostname evidence against the comparable previous run.
- **Hostname difference** — Saved evidence that a hostname was newly reported, still reported, no longer reported, or uncertain across two comparable runs.
- **Relevant source outcome** — For a hostname present on only one side, the outcome of a contributing source on the side where the hostname is absent.
- **Uncertain hostname difference** — A one-sided hostname difference where one or more relevant sources failed to complete successfully. Their saved outcomes explain why absence is uncertain.
