# Keep run records separate with one isolated worker

Status: accepted

## Decision

The API owns a durable run record and hands finite enumeration to one isolated child process at a time. The worker can stop a blocked child without discarding evidence already persisted. A restart can recover queued work, while an orphaned execution lacks a provable process owner.

## Why

The original result object exists only after execution begins. Using it as queue state would conflate operator intent, cancellation acknowledgement, process ownership, and evidence quality. A single worker fits the local operator workflow and avoids output and credential contention.

## Consequences

Import, cancellation, and deadline handling preserve the distinction between lifecycle and evidence. Portable export carries finalized evidence and its original identity. Source contribution uses saved provenance and DNS origins, keeping attribution available without introducing a second tracker.
