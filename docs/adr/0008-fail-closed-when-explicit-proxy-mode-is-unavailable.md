# Fail closed when explicit proxy mode is unavailable

Status: superseded by [ADR 0009](0009-scope-proxy-mode-to-http-transport.md)

## Decision

The original proxy policy rejected direct DNS as well as unproxied HTTP(S) when proxy mode was enabled. It treated proxied DNS as a separate feature.

## Why

An unexpected direct connection can disclose the operator's network identity. Silent fallback would make the transport failure invisible.

## Consequences

ADR 0009 narrowed the guarantee to HTTP(S). It retained fail-closed HTTP(S) and made independent resolver traffic explicit.
