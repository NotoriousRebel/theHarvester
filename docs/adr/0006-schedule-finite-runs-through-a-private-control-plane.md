# Schedule finite runs through a private control plane

Status: accepted

HarvestView keeps schedule policy in separate local SQLite state and dispatches through the ordinary single-worker queue. This keeps recurrence and overlap policy out of portable evidence and gives scheduled runs the same lifecycle and evidence guarantees as manual submissions.

Dispatch reserves an ID before submission because run creation can report failure after writing the row. Recovery can check that ID before repeating the submission. An external scheduler or distributed queue would require measured demand.
