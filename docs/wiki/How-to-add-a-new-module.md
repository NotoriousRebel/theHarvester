# How to add a new discovery module

Use [CONTRIBUTING.md](https://github.com/laramies/theHarvester/blob/dev/CONTRIBUTING.md) for planning, setup, safe testing, and pull requests.

## 1. Confirm the provider contract

Read the provider's current API documentation and terms. Identify the required credentials, supported query scope, stable evidence fields, and the smallest request sequence that answers the query. Decide how pagination, retries, and polling stop, including how to distinguish a valid empty response from incomplete coverage.

Link to provider-owned pricing and plan quotas. Document the bounds the adapter enforces, including when a result limit and a request or spending limit differ.

## 2. Implement the adapter

Put the adapter in [`theHarvester/discovery/`](https://github.com/laramies/theHarvester/tree/dev/theHarvester/discovery). Reuse shared transport, configuration, parsing, and normalization where they fit. Declare only result routes backed by the provider's response, and check the adapter returns normalized, deduplicated evidence.

Use asynchronous `process()` with `None` for normal completion and a [`SourceExecutionReport`](https://github.com/laramies/theHarvester/blob/dev/theHarvester/lib/source_execution.py) with a stable reason for an early stop. Check [the source-runner tests](https://github.com/laramies/theHarvester/blob/dev/tests/lib/test_source_runner.py) for how the runner finalizes empty, incomplete, and cancelled executions.

### Own the provider conversation

Give the related requests for one provider and authorized target a single owner. Open one `AsyncFetcher.open_session()` with the supplied proxy flag, pass it to shared fetch methods with `session=`, and close it in the owner. Keep the default cookie jar when requests depend on earlier responses. Use `aiohttp.DummyCookieJar()` for independent probes, such as takeover checks, that must not influence one another. Keep session state confined to a single source execution.

Preserve the shared TLS and timeout policy unless the provider contract requires an exception. Return a report for ordinary setup or teardown failures, and let cancellation propagate while releasing owned resources. Before changing a shared fetcher signature, audit positional callers and the owned and borrowed session paths.

Add an offline test showing state from an earlier request survives into a dependent request, where applicable. Assert cleanup both after normal completion and after cancellation. See [provider session lifecycle tests](https://github.com/laramies/theHarvester/blob/dev/tests/discovery/test_provider_session_lifecycle.py).

## 3. Register the source

Add one entry in the [source catalog](https://github.com/laramies/theHarvester/blob/dev/theHarvester/lib/source_catalog.py) and one factory in the [source runner](https://github.com/laramies/theHarvester/blob/dev/theHarvester/lib/source_runner.py). Classify activity by the requests the adapter actually makes. Keep the public source identifier stable and use it consistently across code, configuration, tests, and docs.

## 4. Add credentials when needed

Add empty fields to the [packaged key template](https://github.com/laramies/theHarvester/blob/dev/theHarvester/data/api-keys.yaml) and wire them to the adapter through [`Core`](https://github.com/laramies/theHarvester/blob/dev/theHarvester/lib/core.py). Check that missing required credentials produce a clear outcome and optional credentials preserve the documented keyless path.

## 5. Add focused coverage

Follow the [offline provider contract requirement in CONTRIBUTING.md](https://github.com/laramies/theHarvester/blob/dev/CONTRIBUTING.md#discovery-providers). Use fixtures to show that results and stop reasons agree with the provider contract, including any limit that leaves retained evidence incomplete.

## 6. Update operator documentation

Add a row to the [README source matrix](https://github.com/laramies/theHarvester/blob/dev/README.md#discovery-sources). See [the matrix contract tests](https://github.com/laramies/theHarvester/blob/dev/tests/test_readme.py) for checked columns.

In the pull request, link to the provider's API documentation and explain any intentional exception to shared transport behavior.
