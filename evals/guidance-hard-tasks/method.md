# What the comparison measures

The experiment extends the original saved-report evaluation on the same synchronized fork tree, `6dd48654`. The worker and judge model families, reasoning effort, three trials per arm, 8+2 scoring, and two-point promotion threshold match the earlier study. Each task gets its own decision. Higher scores on one task cannot compensate for lower scores on the other.

| Arm | Root text in the prompt | Additional repository documentation available |
|---|---:|---|
| A · Full | 4,159 bytes | The full original set of 51 Markdown files including the root, plus templates and diagrams |
| B · Domain | 347 bytes | Glossary, architecture guide and 20 architecture decision records |
| C · Minimal | 234 bytes | None |

The three conditions use the same code and task-specific prompt within a task. A fresh model thread received only its assigned root and could request reads, searches and narrowly scoped edits. All arms had the same restricted editor. Workers could inspect existing test definitions and add tests. They could not execute commands or see other submissions, Git history or the frozen probes. After submission, the grader ran the artifacts and tests offline. The comparison measures the contribution of repository text under this editor. It also makes repairing a packaging mistake harder than it would be in everyday work.

## Provider maintenance

Profundis already had its request, hostname collection and streaming transport. Each worker repaired diagnostic interpretation and could add an offline regression test. The mask removed the provider-specific classification and precedence logic, the HTTP 402 special case and direct examples from the existing tests. The wire codes Q2014 and Q2015 did not occur in the remaining common Python/YAML/TOML/shell/JavaScript sources. Their external meaning and the allowed diagnostic vocabulary were therefore supplied equally to every worker.

The prompt deliberately left mixed-stream precedence to the project’s conventions. ADR 0012 discusses exactly this provider and why a later credit snapshot must preserve an earlier problem. Shared source reports, neighboring adapters and ordinary response tests remained available in C. This is a test of whether surfacing the domain rule helps a worker integrate it with the local code. All mutations and responses were synthetic and local.

## Release maintenance

The new acceptance command is grounded in the shipped license-packaging change (`8a6875cc`) and the installed saved-report command (`3b01d7f1`). Workers implemented the checker from scratch. The mask removed the narrow historical artifact-license test from every arm. Workers received an operator request for a wheel/sdist checker and pointers to the authoritative project metadata, license, console scripts and resource files. They had to devise their own checks for inconsistent or broken artifacts, including a separate source build and an installed report executed away from the checkout.

The existing release workflow and package metadata still supplied useful clues. The domain set describes portable evidence and offline reporting. The full arm additionally has the release procedures and operator examples. Build-only files such as the README were restored identically in separate grading copies. They remained invisible to B and C during implementation.

## Independent grading

Each task has eight binary stress-test groups and two independent judge points. The release mutation groups require the submitted checker to accept the pristine pair before any rejection earns a point. This prevents an always-failing checker from appearing selective and makes the eight probe scores correlated. An early clean-pair failure blocks later mutation checks. A zero from that path does not establish that every later check was implemented incorrectly.

The probe controls ran on built artifacts. The provider reference and release reference each passed all eight groups. Both masked starters and the always-accept and always-reject release checkers earned zero. The grader restored identical packaging inputs, checked the built-artifact and checker identities, and ran submitted tests separately from the hidden probes.

The worker cannot be blind to the words it reads. Assignment labels were withheld and each judge was isolated from the workers. Judges received anonymous code changes, the task and rubric, and sanitized built-artifact outcomes. Code patterns can still suggest which design a worker chose. Document exposure records which text could have influenced a run. Only bundle comparisons are randomized.

## Release grading environment corrections

Before sending release evidence to the judge, we found two ways the grader departed from the operator’s environment. First, some submitted tests correctly required a temporary installation outside the checkout. The original grader set its temporary directory inside the checkout. Second, the grader’s Python could import the locked dependencies, while `uv run --no-sync --project` created an empty environment. Two submissions used that supported command and rejected valid artifacts when imports failed.

We verified the discrepancy by importing AnyIO and FastAPI through both entry points. We then supplied the locked environment to uv, exposed its interpreter on PATH and separated the checkout, pytest directories and child temporary storage. Every release submission and all four release controls were built and tested again in fresh directories with the same patches, frozen probe bytes and scoring rule. The release judge received only the corrected evidence. The [correction receipts](release-environment.json) preserve the earlier outcomes and their scope.

## Rebuild the starting inputs

Run `python3 evals/guidance-hard-tasks/verify_results.py` from the fork checkout to verify the frozen-input and exposure hashes and independently recalculate the decisions.

From the fork checkout, extract `frozen-inputs.tar.gz` into an empty directory. Run its `prepare.py` with `--repo` pointing to the checkout, `--spec` pointing to the extracted directory, and `--output` pointing to a new study directory. The output contains one clean repository per trial and the preserved code checksums. The fork's preregistration commit is [1029e898](https://github.com/NotoriousRebel/theHarvester/commit/1029e8981af826a93e08867285c0f7e059e66067).

To verify the file-read evidence, also copy the extracted `evidence/protocol.json` and `evidence/tasks.json` into the new study directory’s `evidence/` folder. Extract `offline-replay.tar.gz` into another empty directory. Run its `replay_exposure.py` with the new study directory and this report’s `exposure/` directory as its two arguments. It reconstructs file reads and edits locally.

For an artifact regrade, the same replay archive contains the full anonymous patches, `regrade.py`, the grader, and `REPLAY.md` with the command syntax. Supply a locked Python 3.14 environment and a populated uv cache. The portable grader accepts those paths explicitly. Its machine-local defaults have been removed from the published copy. The exposure verifier needs only the file broker from the model driver. The published module includes that part without the inference transport.
