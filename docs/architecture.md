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

## Milestone 4

The source manager authorizes both exact local directory roots and canonical GitHub owner/repository identifiers. GitHub registration is metadata-only. Each remote scan requires separate network consent and a validated branch, persisted at enqueue time. A private temporary repository shallow-fetches the exact branch ref over HTTPS, verifies and checks out the commit SHA, then passes that isolated root to existing scanner adapters. The SHA is saved before scanning and all selected scanners share the checkout. The aggregate scan is finalized only after cleanup. Git errors and source preparation failures do not produce clean findings.

Git configuration and arguments are fixed by the backend. A private token, if configured, is supplied only to the fetch process through its isolated environment, with HTTPS-only protocol and redirects disabled. No remote hooks, submodule checkout, LFS smudge or repository code execution. Git tree and workspace resource limits are enforced with a runtime monitor. Migration 0001 rebuilds the projects table for GitHub sources, adds scan branch/source error columns, and checks foreign-key integrity inside the migration transaction.

## Milestone 5

The optional AI module uses an explicit provider interface. OpenAI uses a fixed HTTPS Responses API endpoint with storage disabled; Ollama uses the fixed loopback API and checks that the configured model is local. Both have bounded input, output, timeout and structured response validation. Providers are disabled by default; no automatic AI calls occur on scan completion.

The `ai_actions` table associates a model request with a persisted finding and scan, immutable sanitized context, chosen model, approval state, optional parent/tool, assessment and usage. AI assessments do not update deterministic findings or human review status. The server requires authenticated local access, scope verification, explicit approval and separate paid/cloud consent before OpenAI calls. An approved request is claimed transactionally and cannot be replayed. Model suggestions may propose only two fixed aggregate read-only tools. Local tool approval creates a separate pending provider request for review with no automatic transfer. Raw scanner content and repository paths never enter the prompt.

Token reservations and estimated micro-USD cost are checked before dispatch against per-scan and UTC-day limits. Actual usage is persisted when provided, including failed assessments with known usage; unknown failures retain their reservation. A server restart marks interrupted requests failed. Pricing and token estimation are configurable and are not guarantees of provider billing.

## Milestone 6

The memory module stores append-only human review observations, explicit AI feedback, manual test outcomes and project notes in `memory_entries`. A finding verdict update and its observation are committed atomically. The observation records source IDs; scanner and commit provenance are derived from persisted scan/run records. Review corrections create new events. Revocation disables reuse without erasing historical labels. No automatic fine-tuning, scanner-rule mutation or source execution occurs.

The memory retriever scopes observations to an identical fingerprint, scanner and project, resolves the newest entry per observation kind, and includes only explicitly remembered, non-revoked decisions. AI drafts opt in and carry structured labels with the local memory IDs recorded in `ai_actions.memory_entry_ids`. Free-form notes, raw source and credential values are not part of AI request context. Pending drafts containing stale memory are rejected before provider dispatch.

The evaluation module compares completed AI priority predictions against the latest human feedback label, separating provider/model and memory usage. Accuracy, coverage, high-priority precision and recall are computed deterministically. Labeled fixture evaluation accepts paired offline predictions and does not infer a real-model improvement from synthetic examples. Human-observed test outcomes remain distinct from deterministic scanner results and AI claims.

## Milestone 7

OSV-Scanner uses isolated validated npm dependency snapshots and explicit network approval; it checks package coverage and groups advisory aliases while preserving scanner provenance. Trivy config uses filtered local Dockerfile/Kubernetes/CloudFormation/ARM text snapshots and embedded checks with updates and telemetry disabled. Scanner compatibility failures, tool failures and incomplete results remain distinct from clean completed runs.

The report service projects saved scan/run/finding records into a safe, versioned JSON report and escaped Markdown report. It omits raw evidence, approved absolute source references, human notes and raw model responses, and represents AI metadata separately. Comparisons use the previous terminal scan of the same project and branch and compare fingerprints only for completed scanner runs with equal versions and adapter revisions, excluding recorded check exceptions. The expanded Trivy scope records adapter revision 2 in the existing run summary; older runs remain readable. Findings missing from a subsequent scan are labeled “not observed”, not verified remediations. API authentication and loopback protections also apply to exports.

## Future extensions

Additional ecosystems, native/mobile diagnostic tooling, Firebase emulator rules testing and authorized dynamic/container artifact testing require their own explicit scope, compatibility, resource controls and regression fixtures.

## Isolated testing lab

The same scan queue, cancellation and reporting pipeline supports three explicitly separate modes. A private config allowlist binds exact registered local roots to a loopback test URL, a relative APK/IPA, or Expo manifest diagnostics. The browser selects only approved asset/scanner pairs and confirms per-run consent. ZAP uses a fresh dedicated passive session, MobSF uses a disposable static-analysis service, and Expo Doctor runs a locally approved digest-pinned image with a sanitized read-only snapshot and disabled networking. Tool and response limits apply; the external lab services require independently configured isolation and resource boundaries. Neither raw responses nor secrets enter findings. MobSF scorecard observations and Expo diagnostic totals are represented separately; the latter create no vulnerability findings. Lab scans are excluded from fingerprint comparisons.
