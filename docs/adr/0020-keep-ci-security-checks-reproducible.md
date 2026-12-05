# Keep CI security checks reproducible

The pinned Playwright release supports the Ubuntu 24.04 browser runner. Image and browser updates need overlapping support. See the [HarvestView browser workflow](../../.github/workflows/harvestview-e2e.yml).

Scorecard can mistake the self-repository workflow notation for an unpinned dependency. Local workflow paths avoid this and explain the exception in [zizmor configuration](../../.github/zizmor.yml).

Scorecard needs commit, review, and check history to compute its scores and scoped writes to publish and upload SARIF. CodeQL reads Actions metadata. CodeQL uses the same branch filter for its push and pull-request triggers; Scorecard has its own triggers. See [Scorecard](../../.github/workflows/scorecards.yml) and [CodeQL](../../.github/workflows/codeql-analysis.yml).
