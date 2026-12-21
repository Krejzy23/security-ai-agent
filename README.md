# AppSec Platform

Local-first application security workspace for explicitly authorized projects. Milestone 1 establishes the foundation and health monitoring.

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

The local API restricts Host and Origin and binds to loopback. The app currently exposes only a read-only health endpoint. Before privileged project/scan endpoints are introduced, implement a local session authorization mechanism and canonical approved-root validation. See [architecture](docs/architecture.md).
