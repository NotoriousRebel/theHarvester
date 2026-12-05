# Keep the operator hostname as the exact scope boundary

Status: accepted

## Decision

The canonical hostname supplied by the operator defines the authorized subtree. A leading `www.` is part of that name.

## Why

Removing `www.` expands a request for one DNS subtree to the broader domain. DNS supplies no alias equivalence that authorizes that expansion.

## Consequences

A passive provider can require an apex query term. Separating that query from [shared result normalization](../../theHarvester/lib/hostnames.py) keeps the provider usable while preserving the original authorization boundary.
