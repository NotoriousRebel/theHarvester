# Persist ASN organization attribution as sourced evidence

Status: accepted

## Decision

An ASN organization label belongs to a typed observation connecting the run, ASN, exact hostname or IP subject, and producing source or action. [ResultStore](../../theHarvester/lib/database.py) owns that relationship.

## Why

Labels can change or conflict across sources. A normalized relationship preserves those differences and supports cross-run queries without putting a mutable organization field on an ASN or overloading generic result details.

## Consequences

An exact IP subject can select a RouteViews lookup. The label remains evidence for operator review and gives no authority to expand scope.
