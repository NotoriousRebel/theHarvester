# Does repository guidance improve a saved-report change?

The minimal root tied the full and domain-only conditions at a median of 10/10. Neither larger set earned the two-point promotion required by the [preregistration](preregistration.json). The fork now uses the 234-byte root that the minimal condition tested.

| Available repository text | Individual scores | Median | Root bytes in prompt | Median explicit doc reads | Median doc bytes returned by explicit reads |
|---|---|---:|---:|---:|---:|
| A · Full | 10, 10, 10 | 10 | 4,159 | 9 | 41,364 |
| B · Domain | 10, 10, 9 | 10 | 347 | 7 | 27,121 |
| C · Minimal | 10, 10, 10 | 10 | 234 | 1 | 236 |

The document-read byte counts include line-number formatting. They exclude the injected root, search snippets and reads of code. All three minimal workers explicitly reopened the root once. The [individual scores and grading reasons](scorecard.json) use trial IDs in the order recorded within each arm in [the condition manifest](conditions.json).

## What changed

The synchronized fork had 51 tracked Markdown files totaling 278,324 bytes. The audit also inventoried 19 templates, diagrams, license files and configuration inputs. The [file inventory](inventory.md) gives byte sizes before and after, claim counts and observed exposure. There are 489 [classified claim groups](claims.jsonl), including 251 restatements, 56 mechanically enforceable claims and 182 judgment calls. Another 215 [source ranges](section-map.jsonl) map presentation, operator documentation and historical material. Line numbers address the **original** source. The ledger records original wording that survived, was edited or was removed. A file's retention records its human purpose separately from its value in a worker prompt.

Six files dedicated to steering agents and documenting that steering were removed, including the coding review checklist and the three files in `docs/agents/`. The other edited files retain contributor instructions, operator vocabulary, design inputs and architectural history. The 34 edited or removed Markdown files fell from 108,525 to 39,468 bytes. The other 17 Markdown files had no content changes. No repository-local skill manifests or Cursor rules existed in this snapshot. Host-global skills and the dirty local checkout were outside the fork inventory. C hid the reference documents from its workers. The fork keeps its remaining human-facing documents discoverable by repository search, so an agent in an ordinary checkout can see more than it saw in C.

| Former prose or observed failure | Execution in the fork |
|---|---|
| Check links in the root guide | The offline suite checks tracked root, wiki, contributor and architecture Markdown links, including wiki-style names, fragments and links that resolve only in a developer's untracked files. |
| Align release version and changelog | Routine CI checks release ordering and package compatibility. Release branches can request a dated version match. Tag dispatches require it automatically. |
| Use the correct fork for planning | A tested read-only resolver accepts an explicit repository or issue/PR URL and honors the clone's planning override for unqualified references. |
| Retain keyboard focus, support reduced motion and keep long saved targets readable | Two Chromium tests exercise the import dialog with a keyboard and a 125-character target on a narrow viewport. |
| Keep routine work offline and preserve source contracts | Existing network guards, source contract coverage, type checks, the source catalog and the release workflows already enforce specific behaviors. Their individual owners are named in the claim ledger. |
| Worker sent an unsupported search argument | The [transcript lint](lint_transcript.py) detects undeclared tool arguments. Replay confirmed all three historical occurrences returned exactly the permitted search results. |

A credential's sensitivity, whether an operator authorized a live action and whether architectural evidence establishes control still require judgment. Hosted branch permissions and maintainer release approval belong to the repository owner. Accessibility coverage applies to the tested interactions. Provider-specific exception, cancellation and rate-limit behavior continues to be tested at each adapter's boundary. Each adapter needs fixtures for its own response protocol.

## Experiment

The synchronized fork commit `6dd48654` has the same tree as upstream dev `4f521ea7` and preserves the original fork commits. The task replays the existing `harvest-report targets` feature from `3b01d7f1`. The harness removed the parser entry, implementation branch, private inventory helper and four historical feature tests. It adjusted the old help assertion identically in all nine clean checkouts. Shared normalization, row formatting, fixtures and other report commands stayed available. This tests an agent's ability to find and reuse an existing report architecture.

Three independent ephemeral `gpt-6.2-sol` threads ran per arm with medium reasoning effort. They shared a task and four operations for listing paths, reading line ranges, searching text and editing Python. All code snapshots had the same SHA-256. Each implementation saw its root in the prompt. Other documents required a file read or a search hit. A included the public operator contract where present. B included the glossary, architecture and decision records. C had only its minimal root among treatment files. Licenses, normal source code, configuration and tests were shared. Workers could not run shell commands or their tests. The grader ran the tests on the submitted artifacts.

Each submission was built as a wheel, installed into an isolated location, and graded through its installed console entry point and synthetic SQLite databases. Packaging used the same release inputs for every artifact. All nine wheels passed 8/8 probes. The intact command scored 8/8 and the masked control scored 0/8. The probes cover exact hostname and free-text scope, canonical identities, both output formats, selector rejection, older records outside a default page, nonterminal records and a legacy schema marker. The [per-probe verdicts](probes.json) and [artifact hashes](artifact-hashes.json) include both controls. The `worker_tests` value is the pytest exit code for each submission’s own relevant tests.

A separate `gpt-6.2-astra` thread received only the task, grading rubric, anonymous source diffs and normalized wheel/CLI evidence. The [exact blind packet, gzip-compressed](blind-packet.txt.gz) omits treatment labels, trial IDs, branch names, Git revisions, local paths and worker notes. The judge had no tools. It awarded one point for a meaningful offline CLI test and another for reusing the application's contracts. One domain-only implementation opened a separate SQLite connection and queried the schema directly. It passed all eight probes and lost the reuse point. This occurred once. The sample does not establish that the domain documents caused that design choice. [Raw judge grades](judge.json)

## Which text was seen

The [file inventory](inventory.md) names every never-opened file. Of 60 treatment files, **50 had no explicit line-range read in any trial**. Three of those returned only search snippets, the README, changelog and migration guide. **47 never contributed content at all.** Full-condition workers saw the root through the prompt without reopening it. They opened nine distinct other files, including the code review checklist, architecture, glossary, three ADRs, contributor guide, domain guide and results wiki. The domain workers opened the root and five domain files. None of the three issue forms or six diagrams contributed content. No skills were available to open.

The [exposure matrix](exposure/document-exposure.jsonl) records each document and trial, including filename listings, search-hit lines, partial/full reads and the injected root. A source scanned by the broker is exposed only to the extent its content appeared in the response. An independent [transcript replay](exposure/summary.json) checked all 449 calls and every final edit. Two workers tried to edit on-demand documentation, one in A and one in B. The identical Python-only editor rejected both attempts. A third write failed because its snippet had no unique match. This experiment cannot score any benefit from documentation updates. Three successful searches included an unused argument outside the advertised schema. Their actual results matched the permitted arguments exactly. A non-trial startup check detected a host instruction file before generation. A macOS read barrier removed it. Every scored start reported an empty instruction-source list and environment list. Provider-internal prompt assembly was outside the observable interface.

The full condition consumed more document reads without adding points on this task. The evidence supports the smaller default for this benchmark. One replay with three workers per arm cannot estimate effects on provider maintenance, triage, live-target authorization or release decisions. All arms retained the same authorization boundary. This experiment cannot estimate its marginal benefit or establish a causal effect for any individual document.

## Verification of the proposed changes

The full offline suite passed 2,836 tests with six skips. All 43 Chromium tests passed. Ruff lint and formatting and ty passed. In disposable checkouts, a missing wiki page, stale anchor and staged release heading for the wrong package version each failed the new checks. A tracked document pointing into untracked local work failed until the destination was staged. The former agent-guidance link test inspected outgoing links only in the root AGENTS.md.

## Recheck

From the fork checkout, run `python evals/guidance-2026-12-05/replay_exposure.py` to rebuild all nine clean trees, replay the curated tool inputs offline and compare every result hash with the recorded audit. The [compressed argument stream](tool-arguments.jsonl.gz) contains the inputs needed for replay. Worker notes and raw tool responses are omitted.

From a clone with the sync commit available, reconstruct any clean trial input with `python evals/guidance-2026-12-05/materialize.py K17 /tmp/new-trial-K17`. The destination must be new. The script checks the source digest, index tree, original root commit and clean status. The preregistration and scoring probes were pushed at `26547967` before the first worker ran. The [frozen probes](tests/test_blind_report_probe.py) have the same bytes as that commit. Grade in a separate copy so hidden tests and the scorecard stay outside implementation context.
