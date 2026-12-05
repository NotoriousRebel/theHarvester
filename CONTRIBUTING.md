# Contributing to theHarvester

## Before you start

- Search the [issues](https://github.com/laramies/theHarvester/issues) and [pull requests](https://github.com/laramies/theHarvester/pulls) for existing work.
- Open an issue before investing in a large feature, dependency change, or user-visible behavior change.
- Keep each pull request to one logical change. Leave unrelated cleanup and reformatting for separate work.

Use the [bug report form](https://github.com/laramies/theHarvester/issues/new?template=bug_report.yml) for a minimal, sanitized reproduction.

Use `uv run python tools/planning_repo.py [reference]` to keep planning in the intended fork or explicitly referenced repository. Configure your fork with `git config --local agentSkills.issueTracker YOUR-ACCOUNT/theHarvester`.

## Set up a development environment

theHarvester requires Python 3.14 and uses [uv](https://docs.astral.sh/uv/) for dependency management. The repository's `.python-version` lets `uv` select it automatically.

Fork the repository, then clone your fork and add the upstream repository:

```bash
git clone https://github.com/YOUR-GITHUB-USERNAME/theHarvester.git
cd theHarvester
git remote add upstream https://github.com/laramies/theHarvester.git
git fetch upstream
git switch -c fix/short-description upstream/dev
uv sync --all-groups
```

## Make a focused change

Reuse the existing helpers and add focused regression coverage where it can demonstrate a changed behavior. Read and test the code you submit, including AI-assisted changes.

### Discovery providers

Follow the [provider implementation guide](docs/wiki/How-to-add-a-new-module.md) for adapter lifecycle, transport, and registration. Add one offline test module marked with `pytest.mark.provider_contract("source-name")` for each canonical source. The [Baidu discovery tests](tests/discovery/test_baidusearch.py) show how to mock provider coverage.

## Test safely

Run the narrowest affected test first:

```bash
uv run pytest tests/path/to/test_file.py
```

Before submitting, run the non-mutating quality checks and full test suite:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
uv run ty check
```

For persistence and interchange changes, test canonical export and import round trips. For HarvestView changes, use the [browser suite](.github/workflows/harvestview-e2e.yml) to verify the affected operator workflow.

Use mocks, local fixtures and services, RFC-reserved domains, and TEST-NET addresses. The [test harness](tests/conftest.py) blocks external Python socket traffic by default. Intentional live tests require a `live_network` marker and both `--run-live-network` and `-m live_network`.

Live verification requires explicit authorization for the target and activity. Limit requests and keep collected data out of commits, issues, and pull requests. See [Responsible Use and Scope](docs/wiki/Responsible-Use-and-Scope.md).

## Open a pull request

Push the topic branch to your fork and open a pull request against `laramies/theHarvester:dev`.

The pull request should include:

- the problem and relevant issue;
- the behavior before and after the change;
- the exact tests and checks run;
- sanitized output or screenshots only when they help demonstrate the result;
- any compatibility, provider, rate-limit, or operational risk reviewers should know about.

Use a draft pull request when work is incomplete or verification is still pending. Keep the branch current, respond to review feedback, and ensure required checks pass before requesting a final review.

### GitHub CLI diagnostics

When GitHub access fails, run `gh api user --silent` in the same host context used for `git push`. Report DNS, network, and service errors as connectivity blockers. A sandboxed `gh auth status` failure alone does not establish a credential failure. Use browser publication only when the host command reports missing or invalid credentials.

## Prepare a release

When cutting a release, update the package version in `theHarvester/__init__.py` and the release heading in `CHANGELOG.md` together.

Manually dispatch the **Release validation** workflow against the exact release branch or tag. For a release branch, enable the dated changelog heading check:

```bash
gh workflow run provider-smoke.yml --ref dev -f require_release_heading=true -f run_live=false
```

Tag dispatches enable the heading check automatically. The [workflow](.github/workflows/provider-smoke.yml) composes Python, HarvestView browser, package, and container checks.
Maintainers with explicit authorization may set
`run_live=true` to add bounded P0 provider checks against `mozilla.org`; the live
lane never enables DNS or direct target interaction.

Release publication requires green Python, formatting, lint, typing, container, security, documentation, and HarvestView browser checks at the publication head.

## Security-sensitive reports

Follow [SECURITY.md](SECURITY.md) when reporting a suspected vulnerability. Do not include vulnerability details, credentials, or sensitive collected data in a public issue or pull request.
