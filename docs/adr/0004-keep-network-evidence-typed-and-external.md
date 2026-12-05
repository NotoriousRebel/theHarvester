# Keep network evidence typed and external to target scope

Status: accepted

## Decision

Store observed origin, individual peer route, and RPKI validation as typed observations attached to an external network-prefix result. Keep the scalar origin ASN for consumers that already use it.

## Why

A peer's route view, a provider's origin assertion, and RPKI authorization answer different questions. Their timestamps and producers matter independently. Generic relationship edges would make it easier to mistake routing evidence for registration, ownership, or a scope decision.

## Consequences

The existing structured result details preserve these observations without a separate relationship table. A concrete cross-run query would justify revisiting the layout. Ordinary discovery can use the exact IP from a sourced ASN attribution to look up its most-specific route. Listing an ASN's prefixes requires an explicit ASN target, and the resulting associations remain external.
