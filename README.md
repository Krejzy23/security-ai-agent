# AppSec Platform

A local-first security workspace for developers who want to follow a finding from its first appearance through review, remediation and retesting. Register an authorized project, run a set of scanners and compare the results after a change. The dashboard keeps scanner evidence, human decisions and optional AI advice separate.

**Single-user · macOS · TypeScript · React · Node.js · SQLite**

[Product tour](#product-tour) · [Architecture](#architecture) · [Local setup](#local-setup) · [Security model](#security-model) · [Operator guide](docs/setup.md)

> All 26 screenshots show the application running with synthetic projects, findings, advisory IDs, tool status and AI responses. They illustrate the workflow. The numbers are fictional and do not measure scanner effectiveness.

![Dashboard showing portfolio totals, finding severity and daily scan activity](docs/screenshots/dashboard-01.jpg)

## How to verify a fix

In **Vulnerabilities**, open a static finding and select **Retest original scan**. The launch form locks the asset, branch and scanner selection. Check the original and installed versions, then renew any required network consent. The retest reads the latest authorized source so you can check your changes.

A fall from 16 to seven findings can hide lost coverage. **Scan comparison** shows which tools finished comparable checks, which findings persisted or returned, and which baseline observations remain unverified. Review the proposed fixes before confirming them. The workflow history links each confirmation to both scans and their recorded commits.

[Fix verification guide](docs/setup.md#fix-verification)

## Product tour

Expand a section to see the workflow. Select any screenshot to inspect it at full resolution.

### Dashboard

Review overdue work and high-severity findings by asset. Filter the trend chart by project and scanner coverage to compare the latest result with the first and previous comparable scans.

<details>
<summary>Remediation, project trends and recent activity</summary>

![Remediation progress and project trend with baseline and previous scan deltas](docs/screenshots/dashboard-02.jpg)

![Recent scans, selected scan severity and scanner availability](docs/screenshots/dashboard-03.jpg)

</details>

### Assets and Discovery

Register an approved local directory or authorized GitHub repository. Discovery shows which tools are available and which sources are in scope before a scan starts.

<details>
<summary>Asset inventory and scanner discovery</summary>

![Assets with approved local and GitHub sources](docs/screenshots/assets.jpg)

![Discovery showing scanner versions and availability](docs/screenshots/discovery.jpg)

</details>

### Scans

Select a run, inspect each scanner's outcome and compare two scans of the same project. Review new, recurring and missing findings before applying a bulk resolution.

<details>
<summary>Scan overview, results and comparison</summary>

![Selected project and individual scanner runs](docs/screenshots/scans-01.jpg)

![Scan report with severity and category distributions](docs/screenshots/scans-02.jpg)

![Baseline comparison and changes in findings](docs/screenshots/scans-03.jpg)

</details>

<details>
<summary>New scan, scan history and scan findings</summary>

**New scan** — choose the target, review the selected tools and confirm any required network access.

![New scan target and scanner selection](docs/screenshots/new-scan.jpg)

**History** — reopen a recorded run and check its outcome.

![History of recorded scans and their statuses](docs/screenshots/scan-history.jpg)

**Scan findings** — filter the observations from one run before opening an individual record.

![Scan-specific finding inventory and filters](docs/screenshots/scan-findings.jpg)

</details>

### Vulnerability management

Track ownership, priority, due dates and review decisions across scans. A finding can disappear on a retest while its workflow remains open for verification. The detail view keeps the history of both.

<details>
<summary>Inventory and individual remediation workflow</summary>

![Vulnerability inventory with asset criticality and filters](docs/screenshots/vulnerability-01.jpg)

![Selected finding with assignment, status and workflow history](docs/screenshots/vulnerability-02.jpg)

</details>

### Testing lab

Choose a web or mobile check and review its authorization requirements. Each mode has a separate scope. A passive web check observes a response, while controlled crawling can follow links within the approved list. Active testing requires a dedicated isolated environment.

<details>
<summary>Six testing modes and the scope approval form</summary>

![Testing lab with three web and three mobile testing options](docs/screenshots/testing-lab-01.jpg)

![Controlled crawl scope and authorization controls](docs/screenshots/testing-lab-02.jpg)

</details>

### Reports

Open **Reports → PDF report** on a finished scan. Choose **Executive summary** for one A4 page or **Technical report** for scanner coverage, gate checks and findings. Pick the comparison in Reports first. The Fix plan section ranks up to three currently open, still observed npm groups from that scan. Retest closure counts require a saved human verification event for the exact comparison. Missing results alone cannot prove a repair.

**Generate with Ollama** optionally places a three-sentence summary below the metrics in either PDF. Each click authorizes one local request using the configured model and token budget. Ollama selects from validated sentences based on aggregate counts, coverage and optional comparable changes. No names, paths, evidence or edits go to the model. Regeneration refreshes the report and replaces the wording. Edit individual sentences in anonymized mode or rewrite the internal draft locally. Changing report options or closing the dialog discards the draft. Only token accounting is persisted. Review the preview before sharing. Export also works without Ollama.

PDF opens in **Anonymized** mode. An allowlist removes free text, dates, source identifiers, dependencies, file paths and evidence before preview. Counts and scanner combinations can still be distinctive. **Internal** includes names and technical details. Relative locations are opt-in. Review every page before sharing. Only PDF uses these settings. The browser builds the A4 file locally from flattened images (up to 500 pages or 100 MiB). Text is not searchable. Markdown and JSON remain available for text-based workflows.

Review severity, categories, coverage and comparison results together. Export Markdown for a remediation discussion or JSON for further processing. Check coverage and redaction before sharing an export.

<details>
<summary>Report summary and comparison evidence</summary>

![Selected report with export controls and finding distributions](docs/screenshots/reports-01.jpg)

![Comparison showing findings no longer observed and review options](docs/screenshots/reports-02.jpg)

</details>

### CVE monitor

Schedule dependency checks for approved projects and review new alerts. Check the last run and advisory coverage before interpreting the list of affected packages.

<details>
<summary>Schedules, alerts, check history and advisory details</summary>

![Scheduled dependency checks and unread alerts](docs/screenshots/cve-01.jpg)

![Scheduled check history and advisory refresh coverage](docs/screenshots/cve-02.jpg)

![Illustrative CVE records and affected dependencies](docs/screenshots/cve-03.jpg)

</details>

### DevSecOps

**Security policies** define thresholds and required scanners for each project. **Security gates** record the decision and its reasons for a particular scan. **GitHub Actions** prepares a workflow for review and supports importing CI results. Publishing and enabling the workflow are separate operator decisions.

<details>
<summary>Security policies</summary>

![Policy editor with finding limits and version history](docs/screenshots/devsecops-01.jpg)

</details>

<details>
<summary>Security gates</summary>

![Recorded scan evaluation and policy decision](docs/screenshots/devsecops-02.jpg)

</details>

<details>
<summary>GitHub Actions</summary>

![Repository selection and workflow configuration](docs/screenshots/devsecops-03.jpg)

</details>

### AI assistant and knowledge base

**Milestone 11 · Evaluation.** In Vulnerabilities, open AI feedback for the selected scan and finding. Confirm or correct the priority and rate the explanation and suggested fix separately. If you applied the suggestion, link a later retest of the original static scan. The server checks project, branch, timing and scanner coverage. A missing finding is an observation, not proof of a fix. Deleting the retest removes its contribution. Only the latest review per assessment counts.

Knowledge Base → AI evaluation shows observational scores and a separate paired comparison. A confirmed priority and an earlier approved match (same project, branch, scanner and fingerprint) are required. Prepare local A/B creates two Ollama drafts. Approve each separately in AI assistant. Both consume the normal budget. Only structured history predating the scan is eligible. Labels, notes and later feedback are excluded from both prompts. Only complete pairs count, once per finding and model under the latest label. No model weights are updated. The model name identifies the configured tag, so keep its version fixed between approvals.


Ask for an explanation of a selected finding, review the suggested remediation and record a human verdict. Local Ollama is optional. OpenAI requires explicit consent for data transfer and paid usage. The knowledge base keeps reviewed examples and corrections for later evaluation.

<details>
<summary>AI assessment and human review</summary>

![AI assistant with finding context and provider controls](docs/screenshots/ai-assistant.jpg)

![Knowledge base for human feedback and reviewed examples](docs/screenshots/knowledge-base.jpg)

</details>

### Configurations

Check scanner versions and readiness before selecting tools. The server reads private settings from the local environment.

<details>
<summary>Scanner configuration</summary>

![Configuration cards for installed tools and readiness](docs/screenshots/configurations.jpg)

</details>

## Architecture

The application runs as a TypeScript modular monolith. The React client submits jobs over REST and receives progress through Server-Sent Events. The server checks authorization, prepares the source, runs bounded adapters and normalizes their observations. SQLite stores scan history and review decisions locally.

```mermaid
flowchart LR
  UI[React dashboard] -->|REST| API[Express API]
  API -->|SSE progress| UI
  API --> Scope[Source and scope validation]
  Scope --> Runner[Scan orchestrator]
  Runner --> Tools[Scanner adapters]
  Tools --> Results[Normalized findings]
  Results --> DB[(SQLite)]
  DB --> Review[Comparison, triage and reports]
  Review --> API
  API --> AI[Optional AI review]
  AI --> DB
```

| Workspace | Responsibility |
| --- | --- |
| [client](client/) | React, Vite, Tailwind CSS and Zustand. Navigation, charts, forms and live progress. |
| [server](server/) | Node.js, Express, Drizzle ORM and better-sqlite3. Authorization, jobs, persistence and integrations. |
| [packages/shared](packages/shared/) | Shared TypeScript types and Zod schemas for API contracts. |

See the [architecture notes](docs/architecture.md) for implementation details.

### Scanner coverage

| Area | Tools | What to look for |
| --- | --- | --- |
| Dependencies | npm audit, OSV-Scanner | Known advisories associated with dependency versions |
| Source and secrets | Semgrep, Gitleaks | Rule matches and redacted secret indicators |
| Infrastructure | Trivy Config | Configuration issues in supported files |
| Web | OWASP ZAP | Response observations within the authorized test scope |
| Expo | Expo Doctor | Compatibility diagnostics on a restricted project snapshot |
| Mobile | MobSF | Static APK and IPA analysis, restricted Android dynamic testing |

Availability depends on installed versions, target compatibility and isolation prerequisites. A completed run covers only the selected checks. The [operator guide](docs/setup.md) describes external tools, network requirements, supported inputs and limitations.

## Local setup

Use Node.js **24.24.0 or later within 24.x** and npm **10+**. On macOS, native SQLite compilation may require Xcode Command Line Tools. From the repository root, copy the example configuration on first setup.

```sh
npm ci
cp .env.example .env
npm run db:migrate
npm run dev
```

Open [the dashboard](http://127.0.0.1:5173) and check [API health](http://127.0.0.1:4317/api/health). The gallery uses a separate demonstration dataset. A fresh installation starts with an empty workspace.

1. Choose how to authorize sources. Keep the default server lists (`APPROVED_PROJECT_ROOTS` and `APPROVED_GITHUB_REPOS`) or opt into local browser approvals with `APPSEC_ASSET_APPROVALS=true` in the root `.env`. Restart after changing configuration.
2. Open **Assets → Add asset**. With browser approvals enabled, review the exact directory or GitHub repository and branch, confirm permission and approve. [Revocation and upgrade instructions](docs/setup.md#asset-approvals).
3. Check **Discovery**, then open **New scan** and select an available tool.
4. Review the scope and any network disclosure before starting. Open **Scans** to check completion and inspect the findings.

For a compiled local instance, run `npm run build` followed by `npm start` and open [the local server](http://127.0.0.1:4317). See [setup and operations](docs/setup.md) for GitHub authorization, database backups, optional providers, isolated labs and CI prerequisites.

## Security model

- **Authorization.** Use only projects and test targets you own or have explicit permission to assess. The API binds to loopback. Keep this single-user workspace private.
- **Execution.** The server validates source boundaries, restricts scanner commands and arguments, and applies time and output limits. Treat repository contents and scanner responses as untrusted input.
- **Data handling.** Keep credentials, databases, reports and private project paths out of Git. Dependency services can receive package metadata. Review each integration's data flow before opting in.
- **Human review.** Preserve original scanner evidence separately from model suggestions. Verify fixes with comparable coverage and review changes before closing findings.

## Development checks

Run these commands from the workspace root. Optional lab services have their own validation instructions in the [operator guide](docs/setup.md).

```sh
npm run lint
npm run typecheck
npm test
npm run build
```

### npm fix plan

Open **Vulnerabilities → Fix plan** to review npm audit findings per project and branch. The queue uses the most recent npm run. Select an earlier baseline to compare its findings with the latest run. A matching advisory at the same installation path can persist through a version change. Missing findings require comparable, complete coverage. Review the scan comparison before changing workflow status.

New scans retain validated npm fix hints. Direct targets must appear in the root manifest. Older scans and ambiguous dependency chains fall back to affected-package groups. Grouping suggests possible shared work and never installs dependencies. Manual priority replaces the suggestion for each finding. Highest effective priority, severity, asset criticality, fix availability and group size determine the order.

### Dependencies and licenses

Select **Assets → Dependencies** for a local or GitHub asset. Run a new approved npm audit on a synchronized npm lockfile v2/v3 to capture a snapshot. Older scans have no historical inventory. Each completed npm run stores a local inventory alongside its findings. Removing the scan deletes the snapshot. No additional registry request, installation or package script is required for inventory or export.

Search by package, version or license. Direct means a top-level installation declared in the root manifest (including development, optional and peer dependencies). Counts use distinct package/version pairs. A package installed both directly and transitively at the same version appears once as direct. Finding links use the exact audited installation location. Fix plan opens the current asset queue. Compare two snapshots to see added and removed packages and changes to version sets.

The license review reads lockfile declarations only. Missing fields are unknown. Unsupported identifiers and expressions, conflicting declarations and recognized copyleft terms require manual review. These labels do not establish compliance. The CycloneDX 1.6 JSON export is a flat inventory without installation paths, credentials, source URLs or raw evidence. Only unambiguous supported license IDs are included as licenses. Check omitted counts and private package names before sharing.

### Scanner review

In Scan findings, use Scanner review to filter by a reported rule or open the queue of unreviewed matches. The counters distinguish files in the local snapshot from files listed by the tool. A difference may reflect language or rule scope. The difference alone does not block comparisons. An explicitly empty scanned-file list or reported check exceptions still prevent verification. A partial run cannot establish absence in a retest. Older reports without a scanned-file list show unknown coverage. File and line refer to the scanned revision. Source snippets, raw skipped paths and data-flow text are discarded.

Focus one scanner to select an exact rule, advisory, package or file. Review pending opens all unreviewed findings for that scanner. Clear filters restores the full list. Run counters remain independent of text filters. npm audit package counts may differ from normalized findings. Expo Doctor and MobSF Dynamic show diagnostic observations separately. A failed or partial run cannot establish a clean result. Counters only reflect retained report metadata.

### Testing Lab → Network

For an approved project, record an authorized session in Chrome DevTools → Network and export a sanitized HAR. Choose the file in Testing Lab → Network. The browser builds a preview locally without replaying requests. Pick the application host, review all displayed hostnames for sensitive identifiers and confirm before saving. Close the preview to discard it. Only an explicitly saved summary goes to the local authenticated API. No HAR is sent to AI or an external service.

Supported input is HAR 1.1/1.2 up to 10 MiB, 5,000 entries and 200 distinct HTTP(S) hosts. Unsupported entries are counted and skipped. A capture contains canonical hostnames without ports, a primary host index, request order, fixed method categories, response codes, millisecond durations, response body sizes and a skipped count. URLs, paths, query strings, cookies, headers, raw bodies, original dates and file names are excluded. Review hostnames manually: hostname labels can contain private identifiers. A different host may belong to the same operator. Status 0 means no response, and negative sizes and durations mean unknown. Body sizes are not wire traffic.

Select a saved baseline to compare it to a preview or another capture of that project. Use the same user journey and cache settings. New or removed hosts indicate differences between observations, not proof of a security issue. The panel covers browser activity only. The history is capped at 50 captures per asset. Delete a capture with confirmation to free a slot. Deleting a capture does not remove the original file from disk.

### DevSecOps review

Security gates shows the most recent static run per asset. Only a recorded decision for that scan and the current enabled policy qualifies as a pass. Older versions stay in the audit history. Pending, missing, disabled and outdated results stay separate from passes. Imported GitHub Actions summaries are unverified and displayed separately with their policy and revision. Import order does not establish production deployment order.

In Security policies, load an older version as a draft and preview the proposed settings against the latest finished static scan. Preview reads saved evidence without running tools, changing policy or recording a verdict. Saving appends an immutable revision. Re-evaluate the scan under the current version to record a decision. Filter gate history by asset, outcome and origin to inspect individual checks. CI publication and Vercel integration remain manual.
