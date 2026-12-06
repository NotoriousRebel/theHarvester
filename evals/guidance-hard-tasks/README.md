# Does domain guidance improve harder maintenance work?

[Release and provider scorecard](scorecard.md) · [What workers opened](documents.md) · [Preregistered design](protocol.json)

The domain documents were used on both harder maintenance tasks. Neither task met the two-point threshold for keeping them as default agent context. The 234-byte root is the selected condition in both comparisons.

| Task | A · Full repository guidance | B · Domain guidance | C · Minimal root | Selected |
|---|---:|---:|---:|---|
| Provider | 9 | 9 | 9 | Minimal root |
| Release | 10 | 10 | 10 | Minimal root |

Scores are medians out of ten from three fresh workers per cell. The preregistered rule starts with C and promotes a larger set only for a gain of at least two median points, separately for each task. Each implementation earned up to eight points on hidden artifact probes and two from a separate blind judge.

## Provider maintenance

Each worker repaired how Profundis records incomplete coverage from an interleaved stream of observations and status messages. The implementation and most revealing example tests were removed from the starting code. The task supplied the vendor wire codes. Workers had to recover the project’s rule for which outcome survives when several control messages arrive. ADR 0012 documents that rule, and all six workers who could open it did.

All nine preserved the serious failure across later limits and benign messages. The seven imperfect submissions missed one of two narrower cases. Four treated a real boolean credit cap as ordinary completion. Three treated an informational snapshot with a string cap and a nested error field as a failure. One domain-only worker and one minimal-root worker passed every probe. No condition improved the median. The two edge cases are executable examples in the [frozen provider probes](frozen-inputs.tar.gz).

## Release acceptance

Workers implemented an offline acceptance command for a wheel and source distribution. They had to accept equally valid repackaging, reject corrupted identity, licensing, commands or resources, rebuild the source archive, and run the installed machine-readable report outside the checkout.

All nine implementations passed all eight hidden probe groups under the promised operator setup. Eight of the nine also passed their own submitted tests. The remaining worker passed seven of its eight tests. Its fixture passed an unsupported size argument to Python’s tar-entry replacement method. The judge deducted a test point for that full-guidance submission. It also deducted an isolation point from one domain-only submission, whose checker accepted a temporary directory inside the checkout. All three minimal-root submissions earned both judge points. [Blind release judgments](release-judge.json)

The first grader run made two full-guidance submissions appear to reject valid distributions. We traced both failures to missing dependency visibility through uv, corrected the grader for all submissions and controls, and reproduced a formerly failing submission’s corrected score from its published patch. The initial apparent disadvantage of full guidance disappeared. [Before-and-after receipts](release-environment.json)

## How much context did workers use?

All 12 workers with domain documents available opened the glossary and architecture guide. All six in the provider comparison also opened ADR 0012. All six in the release comparison opened ADR 0020 on reproducible CI checks. Across the 18 workers, 48 of the 62 tracked documents, templates, legal files and diagrams were never explicitly opened. Some appeared in search snippets. The [per-file table](documents.md) distinguishes the two.

The median domain-only worker received 26,566 repository-document bytes on the provider task and 14,289 on release, compared with 467 bytes on each task with the minimal root. These figures include the injected root and returned lines and snippets, including rereads. One minimal-release worker also opened the canonical license and legal notices. A replay from clean commits reproduced all 1,132 broker calls and all 18 final submission trees. [Exposure measurements](exposure/matrix.md)

## What the result supports

The smaller root remains the supported default for these jobs on this fork. The domain-only bundle raised document exposure roughly 57-fold on provider work and 31-fold on release work without improving either median by two points. The scores also hit a ceiling. With the minimal root already at 9/10 and 10/10, even a perfect run of larger-bundle scores could not clear the two-point threshold. Smaller benefits and value on other tasks remain open questions.

Each condition had three runs with one worker model. The workers could read and edit files but could not run their own tests. A single pass/fail change can move a three-run median. The experiment estimates the effect of each text bundle under those conditions. Individual documents and human uses such as design review or operator onboarding would need their own comparison.

## Evidence and reproduction

- [Method and offline replay commands](method.md), [score verifier](verify_results.py), [frozen inputs](frozen-inputs.tar.gz), [anonymized patches and replay tools](offline-replay.tar.gz)
- [Individual submissions and decisions](scores.json), [artifact probe receipts](artifact-probes.json), [positive and negative controls](controls.json), [release environment corrections](release-environment.json)
- [Provider judge packet](provider-blind.txt.gz) and [votes](provider-judge.json), [release judge packet](release-blind.txt.gz) and [votes](release-judge.json), [judge isolation receipts](judge-audit.json)
- [Initial saved-report experiment](../guidance-2026-12-05/README.md) and [immutable preregistration commit](https://github.com/NotoriousRebel/theHarvester/commit/1029e8981af826a93e08867285c0f7e059e66067)
