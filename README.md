# AppSec Platform

Local-first application security workspace for explicitly authorized projects. Milestone 3 supports npm dependency audits, local Semgrep static analysis and Gitleaks secret detection, with persistent findings and live scan progress.

## macOS setup

Requires Node.js 22.12+ (22.22.3 recommended) and npm 10+. A compatible native SQLite binary is required; Xcode command line tools may be needed if compilation is required.

```sh
npm ci
cp .env.example .env
npm run db:migrate
npm run dev
```

Open http://127.0.0.1:5173. The local API defaults to http://127.0.0.1:4317/api/health.

For a built local application:

```sh
npm run build
npm start
```

Open http://127.0.0.1:4317. The server serves the compiled client and API on the same origin. Set PORT in the root .env to change the API port. Vite uses the same setting for its development proxy. Stop the processes with Ctrl+C.

## Verification

```sh
npm run lint
npm run typecheck
npm test
npm run build
```

## Database

SQLite is stored in gitignored `data/appsec.sqlite`. Drizzle schema changes use `npm run db:generate` and `npm run db:migrate`. Review generated migrations before applying them and back up existing data using SQLite's backup facilities. The server checks database readiness via the health route. Migrations are explicit.

## Run a first audit

1. Stop the server and edit the root `.env`. Set `APPROVED_PROJECT_ROOTS` to a JSON array of **exact canonical directories** you own or have explicit permission to audit, for example:

   ```dotenv
   APPROVED_PROJECT_ROOTS=["/Users/alex/Projects/my-app"]
   ```

2. Restart the server. In the dashboard register the project with its exact path and confirm authorization.
3. Select one or more available scanners and **Run audit**. npm audit requires explicit network consent; the source scanners use local rules and telemetry is disabled.
4. Follow progress, cancel if necessary, and inspect persisted findings and history. Larger dependency graphs can take several minutes; npm audit has a five-minute execution timeout.

npm audit targets are standalone npm projects with synchronized, regular-file package.json and package-lock.json v2/v3 and public registry dependencies. Workspace links, nonregistry sources, symlinked inputs and unsupported dependency formats fail explicitly for that scanner. npm sends dependency names and versions to the public registry. The scanner executable is the trusted npm CLI from the launching npm process, or an explicitly configured absolute `NPM_CLI_PATH`. A controlled dependency snapshot is deleted on completion.

### Optional local scanners (macOS)

```sh
brew install semgrep gitleaks
semgrep --version
gitleaks version
```

Default approved versions: Semgrep `1.190.0`, Gitleaks `8.30.1`. If you install another compatible version, review its CLI behavior and rules, then explicitly set `SEMGREP_VERSION` or `GITLEAKS_VERSION` in the root `.env` and restart. Executable paths default to `/opt/homebrew/bin/semgrep` and `/opt/homebrew/bin/gitleaks`; override with absolute `SEMGREP_CLI_PATH` and `GITLEAKS_CLI_PATH` if needed.

- **Semgrep CE:** four original local JS/TS rules for dynamic evaluation, Function constructor, direct HTML assignment and selected shell execution calls. No registry rules or paid engine. Matches require review.
- **Gitleaks:** bundled rules of the approved CLI version, directory detection only. The report template exports rule ID and location, with CLI redaction and a second normalization barrier. History and archive decoding are disabled.
- Both scanners use a private, temporary text-file snapshot. Symlinks, binaries, dependencies, build output, scanner-specific config and files over 1 MiB are excluded. Snapshot limits are 64 MiB, 20,000 entries and 40 levels. Excluded entries are counted in scanner summaries. Empty snapshots, limits, timeouts and scanner errors are separate from clean findings. Source scanning has a two-minute process timeout. The snapshot is deleted on completion, including cancellation.
- The original rules are maintained in this repository; no Semgrep Registry rules are redistributed. Review tool licenses and bundled rule terms before distributing the platform or binaries.

Local source scanning has a limited rule set and file coverage; it cannot establish that an application is secure. No target code or repository configuration is executed. The CLI binaries are trusted local executables, with data transfer disabled through their supported flags and configuration, rather than a separate OS-level network sandbox.

The local API restricts Host and Origin, binds to loopback and requires a per-process session bearer for privileged routes. The session is obtained by the same-origin frontend using a custom header. It protects against cross-origin browser requests; local processes running as the same user remain trusted. The authorized roots must be maintained by the local operator. Concurrent modifications to authorized files by other local processes are outside the isolation guarantees.

See [architecture](docs/architecture.md).
