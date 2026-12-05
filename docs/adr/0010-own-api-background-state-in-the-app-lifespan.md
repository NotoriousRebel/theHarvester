# Own API background state in the application lifespan

Status: accepted

## Decision

Each FastAPI application lifespan owns an [API runtime](../../theHarvester/lib/api/runtime.py) containing the worker and scheduler. Routes and alternate embeddings can obtain those services explicitly. A durable SQLite lease still determines which worker can execute a shared queue.

## Why

Module globals outlived their event loop, hid dependencies, and could let one application lifecycle retain another's tasks or process registry. Lifespan ownership makes allocation and cleanup match the services using the state. Constructor injection exposes those dependencies with no container framework.

## Consequences

Each service owns and awaits one background task. Several cooperating background tasks would justify reconsidering that design.
