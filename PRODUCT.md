# HarvestView product context

## Product

HarvestView is a local web workbench for finite theHarvester runs and searchable saved evidence.

## Operator

A security practitioner needs to see what was authorized, what ran, what failed, and what evidence remains, often under time pressure.

## Core jobs

- Launch an authorized enumeration or schedule one reusable run template across targets. Show P0/P1/P2 boundaries before execution.
- Request cancellation and distinguish the request from a stopped run.
- Reopen and compare saved evidence without rerunning discovery. Import or export JSONL evidence or a SQLite results database, and inspect managed screenshots.
- Launch a screenshot or DNS brute-force action from a hostname result while preserving the parent evidence.

## Product principles

Default to passive work, require explicit selection for active work, and fail closed when prerequisites are missing. Run one finite job at a time. Keep execution status and evidence completeness distinct. Prioritize dense, readable evidence.

## Platform

Web, served by the local FastAPI app. Desktop is primary, and tablet and mobile support the same operator jobs.
