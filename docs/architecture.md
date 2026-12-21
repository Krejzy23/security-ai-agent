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

## Next milestone

Add a local session authorization mechanism, explicit approved project registration, canonical path and symlink protection, scanner registry and safe subprocess runner. Implement npm audit with explicit network consent and validated output fixtures. Add SSE alongside persisted scan lifecycle state. Security tests will cover the new trust boundaries before enabling privileged operations.
