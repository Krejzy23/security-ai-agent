# Architecture

The npm workspaces use ESM TypeScript. The client consumes the shared Zod API contract and communicates with an Express modular monolith via same-origin REST. Vite provides a loopback-only development proxy. The built frontend is served by Express.

## Foundation

- `packages/shared`: API contracts independent of the client and backend.
- `server/src/config`: validated configuration, fixed loopback binding.
- `server/src/db`: local better-sqlite3 connection, Drizzle schema and SQL migrations. WAL, busy timeout and foreign keys are enabled. The data directory is private.
- `server/src/middleware`: Host and Origin validation, including DNS rebinding protection through an exact host allowlist.
- `server/src/modules/health`: database readiness probe and stable response shape.
- `client/src`: responsive React dashboard with real backend status.

The initial database schema preserves scanner-run provenance. Findings reference a scanner run, which links to its scan and project, avoiding inconsistent redundant scan IDs. SQLite constraints enforce supported statuses and relational integrity. Future scanners must redact secrets before persistence and validate all content independently.

## Milestone 2

The server validates exact canonical project roots against operator configuration on registration and again before each scan. It rejects symlinked input files and verifies regular file identity, size and lockfile compatibility. The scanner receives only validated package metadata in a private temporary workspace and never executes project scripts or loads project configuration. A trusted npm CLI is invoked using Node with fixed argument shapes, a sanitized environment, cancellation, timeout, bounded output and cleanup.

The scan service serializes jobs, stores scan and scanner run state, commits findings and completion atomically, distinguishes failures from clean results and recovers unfinished jobs after restart. SSE emits persisted snapshots of scan status; the client uses the local per-process bearer session for authenticated streams. The npm audit adapter validates report format, severity totals and exit status, links findings to actual lockfile nodes and retains stable fingerprints and scanner provenance.

## Milestone 3

The scanner registry exposes independent CLI availability and exact version approvals. Registration is source-only; each scanner validates its compatibility independently. The scan orchestrator runs selected scanners sequentially and persists each result transactionally. A failed scanner marks the aggregate scan failed while completed runs and their findings retain provenance. Cancellation stops active work and marks remaining queued runs cancelled.

Semgrep consumes original local rules; Gitleaks uses the pinned CLI's bundled defaults. Source snapshots copy bounded regular UTF-8 files into a private workspace without project scanner configuration or symlinks. Local subprocesses use fixed arguments, minimal environment, output and execution limits and process-group cancellation. Gitleaks report templates exclude secret values and raw matches; all scanner output is parsed as untrusted data and normalized with validated locations, fixed descriptions and redacted evidence. Fingerprints include scanner, rule, path and location, with deduplication within each scanner run.

## Next milestone

Add explicitly authorized GitHub source integration and record exact revisions, with isolated clone workspaces and reliable cleanup.
