# AppSec Platform

Local-first application security workspace for explicitly authorized projects. Supports local and GitHub sources, npm/OSV dependency audits, Semgrep, Gitleaks and static Trivy configuration checks, with persistent findings, live scan progress, optional AI-assisted review and report exports.

## macOS setup

Requires Node.js 24.24.0 or later within 24.x and npm 10+. A compatible native SQLite binary is required; Xcode command line tools may be needed if compilation is required.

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

## Asset approvals

For existing installations, stop the backend, back up SQLite and run `npm run db:migrate` once. The migration adds an empty approval table. Existing registrations and scan history remain intact.

The default mode uses server allowlists. To let the authenticated local UI grant access to additional sources, set `APPSEC_ASSET_APPROVALS=true` in the root `.env` and restart the backend once. Only enable this on a trusted single-user workstation. Anyone with access to the local UI session can then approve additional projects.

1. In **Assets → Add asset**, enter an exact absolute directory or a GitHub slug such as `owner/repo` or `https://github.com/owner/repo.git` plus the exact branch.
2. Select **Review target**. Verify the canonical path or normalized repository and branch. The preview expires after five minutes. It checks GitHub syntax offline. Actual GitHub access still requires per-scan network consent.
3. Confirm ownership or explicit audit permission and choose **Approve & register**. SQLite stores this approval across restarts. Approving a project grants no additional lab URLs, artifacts, paid AI calls or recurring checks.
4. Use **Revoke** and confirm to block future scans, cancel queued work, signal running jobs to stop and pause CVE schedules. Earlier reports remain accessible. **Review access** restores the original project ID and scope. Re-enable paused schedules separately.

Environment entries take precedence. Edit the server lists and restart to remove those permissions. If a browser grant also exists, revoke it after removing the environment entry. Setting the switch to false suspends browser grants without erasing them. Re-enabling the switch restores stored grants. The workflow below describes registration with environment lists.

### Moving existing registrations to Assets

With the server stopped, back up SQLite and the private configuration. Use the existing project IDs when transferring approvals. Verify the source type, exact reference and registered branch before removing matching entries from the environment lists. A repository grant in SQLite applies to its registered branch only. Retain all independent Testing Lab restrictions. A lab mapping alone grants no project access. Restart and check the approval column in Assets.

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

### Extended scanners (milestone 7)

```sh
brew install osv-scanner trivy
osv-scanner --version
trivy --version
```

Default approved versions: `OSV_SCANNER_VERSION=2.8.0` and `TRIVY_VERSION=0.77.0`. Executables default to `/opt/homebrew/bin/osv-scanner` and `/opt/homebrew/bin/trivy`, with optional absolute path overrides `OSV_SCANNER_CLI_PATH` and `TRIVY_CLI_PATH`. Availability is checked against the exact configured version.

- **OSV-Scanner:** scans the validated, isolated npm package-lock snapshot, uses the OSV vulnerability service, and requires explicit network consent before each scan. Dependency names and versions may leave the machine. Dependency resolution, call analysis and remediation commands are disabled. Package coverage and group/exit consistency are checked. Aliases within OSV advisory groups are retained without duplicating that group. Severity is normalized from categorical advisory metadata when provided; otherwise it is unknown (a supplied CVSS vector may be retained). Other lockfile ecosystems need individual safe snapshot adapters.
- **Trivy config:** uses its bundled local checks for Dockerfiles, Kubernetes YAML, AWS CloudFormation templates and Azure ARM templates. JSON templates are limited to conventional names (`template.json`, `azuredeploy.json`, `*.template.json`, `*.arm.json`, `*.cloudformation.json`). It receives a filtered private text snapshot, no original configuration or ignore files, and no secret or vulnerability database scan. Check updates, version checks and telemetry are disabled. It does not build/pull images, contact clusters, scan Terraform or evaluate Helm. No applicable configuration is reported as an incompatible/skipped run. Check exceptions retain valid findings and mark report coverage incomplete.

The adapters use the existing bounded CLI runner, isolated temporary workspaces and structured result normalization. See [OSV source scanning](https://google.github.io/osv-scanner/usage/scan-source) and [Trivy config CLI](https://trivy.dev/docs/dev/docs/references/configuration/cli/trivy_config/). Review binary and bundled-rule licenses before redistribution. See the isolated testing section below for web and mobile prerequisites.

## Authorized GitHub projects

GitHub access requires the operator to authorize exact `owner/repository` identifiers in the root `.env` before restarting the app:

```dotenv
APPROVED_GITHUB_REPOS=["your-account/your-repository"]
```

For private repositories, optionally set `APPSEC_GITHUB_TOKEN` in the private `.env` or shell to a least-privilege, read-only GitHub token restricted to the approved repositories. The token stays server-side and is used for authenticated Git fetches and explicitly requested GitHub Actions status checks. It is not accepted through the API or stored in SQLite. Public repositories work without a token.

Choose **GitHub repository** in the project registration form and enter the approved identifier and default branch (e.g. `main`). Only environment-approved repositories support branch overrides. Browser approvals cover the reviewed branch only. Confirm GitHub network access independently from npm audit consent. Registration itself does not contact GitHub.

For each GitHub scan, the server creates a private temporary Git repository, shallow-fetches the exact branch ref over HTTPS from github.com, verifies the full commit SHA, checks the tree against file/count limits, and checks out that commit detached. The same checkout is used for all selected scanners. The branch and verified commit appear in scan details and are saved with scan history. Source preparation failures are separate from scanner findings.

Git uses a fixed local executable, empty template and hooks, disabled system/global configuration, disabled redirects, credential helpers, submodule recursion and LFS smudging. No external URL, SSH, local path, tag or arbitrary Git arguments are accepted via the API. Checkout is bounded to 20,000 tree entries and 128 MiB of declared blob content, monitored with a 256 MiB temporary workspace threshold and a two-minute fetch timeout. The disk threshold is checked periodically and is not an OS filesystem quota. The private workspace is removed after scans complete or are cancelled; gitlinks and symlink contents are not followed by scanners. Local projects retain existing behavior without claiming an exact commit for mutable working directories.

For an existing installation, stop the dev server before running `npm run db:migrate` and restarting. The migration adds GitHub projects and branch/source-error metadata while preserving existing projects and scan history.

The local API restricts Host and Origin, binds to loopback and requires a per-process session bearer for privileged routes. The session is obtained by the same-origin frontend using a custom header. It protects against cross-origin browser requests; local processes running as the same user remain trusted. The authorized roots must be maintained by the local operator. Concurrent modifications to authorized files by other local processes are outside the isolation guarantees.

## Optional AI assistant

The application works with both providers disabled. AI requests are separate from scanner findings and human verdicts. In a finished scan, select a finding and an available provider in **AI assistant**, prepare a draft, inspect the exact metadata preview, then approve or reject the request. Each approved action can run at most once.

### Local Ollama

Install Ollama separately if desired and run it in local-only mode with `OLLAMA_NO_CLOUD=1` (or set `disable_ollama_cloud` in its server configuration). Choose and install a local model yourself; this application never downloads models. Set in the root `.env`:

```dotenv
AI_OLLAMA_ENABLED=true
AI_OLLAMA_MODEL=your-installed-model:tag
```

The backend uses only `http://127.0.0.1:11434`, rejects cloud/remote model names and checks model metadata before inference. The local Ollama daemon must be trusted and configured to disable cloud features. No API key is needed. See [Ollama local-only configuration](https://docs.ollama.com/faq). The Settings page and AI assistant check the configured model through the same bounded local metadata endpoint before presenting it as available. An unavailable server, missing model or unconfirmed local model is reported without displaying raw provider errors.

### OpenAI API

To opt in to paid cloud API usage, choose a supported model and verify its current input/output pricing with your OpenAI account. Set server-only values in the private root `.env` or shell:

```dotenv
AI_OPENAI_ENABLED=true
AI_OPENAI_MODEL=your-approved-model-id
OPENAI_API_KEY=your-server-only-key
AI_OPENAI_INPUT_USD_PER_MTOK=your-reviewed-input-price
AI_OPENAI_OUTPUT_USD_PER_MTOK=your-reviewed-output-price
```

Replace placeholders with actual values; prices are numeric USD per million tokens. The UI requires both explicit metadata transfer consent and paid usage consent for every request. OpenAI calls go only to its Responses API with response storage disabled. No API key is returned to the frontend. See [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create) and [pricing](https://openai.com/api/pricing/). Provider retention policies still apply.

### Tools and budgets

The model may propose one allowlisted read-only tool: `scan_summary` or `related_findings`. These return severity counts for the selected scan or matching rule, scoped by the persisted finding and scan IDs. A user must explicitly approve tool execution. Tool results create a new pending request with a fresh preview and approval; the model cannot invoke the tool automatically or choose paths, commands or IDs. AI suggestions are advisory, not verified tests.

Only allowlisted structured scanner metadata is sent: scanner/category, severity, rule/advisory identifiers and (for SCA) package name/version. Source code, file paths, project names, raw evidence, scanner descriptions and secrets are excluded. Responses use a strict schema and credential-pattern redaction. Arbitrary model output is untrusted text; no commands or changes are executed.

Limits are configurable through `AI_SCAN_TOKEN_LIMIT`, `AI_DAILY_TOKEN_LIMIT`, `AI_MAX_OUTPUT_TOKENS` and `AI_DAILY_USD_LIMIT`. The app reserves conservative estimated input tokens plus the maximum output and estimated cost before calling a provider, using the supplied prices. It records provider-reported input/output tokens and cost estimates per request, scan and model, and retains reservations for failures with unknown usage. Daily budgets reset by UTC date. Cost estimates are not provider billing guarantees; configure a separate provider-side spending limit as appropriate. Actual reported usage takes precedence over estimates.

Run `npm run db:migrate` with the server stopped before first use of the AI tables. Restart after changing provider configuration.

## Human review, memory and evaluation

Open a finished scan and use **Human review & knowledge base** to record a confirmed finding, false positive or reset to unreviewed. You can also add a manual test outcome or a project-specific note. Each observation requires explicit human acknowledgment and is stored with its project, scan, finding and applicable scanner/commit provenance. New reviews append history and update only the human verdict field, not deterministic scanner severity or evidence.

Review a completed AI assessment using its feedback form. Select whether it was helpful, partial or incorrect, and optionally label the expected priority. The most recent explicit label for that assessment is used in evaluation. Choose **Approve structured labels for future AI memory** only if you want the structured observation to be reusable. Project notes and all free-text corrections remain local; avoid entering credentials or raw source in them. Memory reuse can be revoked while the historical human review remains intact.

When preparing a new AI draft, optionally select **Include approved matching human memory**. Retrieval is limited to the exact fingerprint in the same project and scanner, uses the latest observation per kind, and excludes unapproved, revoked or superseded observations. Only structured verdicts, priority corrections, ratings and human-reported test outcomes are added to the preview. The action records the exact local memory entry IDs used. If the memory changes before approval, the pending action must be recreated. The model never changes its own memory, modifies scanner rules or fine-tunes itself.

The evaluation dashboard compares the AI priority to the latest human-provided expected priority, grouped by provider/model and whether memory was used. Accuracy is exact priority agreement, coverage is the fraction of non-abstaining predictions, and high-priority precision/recall use urgent/high as the positive class. Unknown human labels are excluded; unknown model predictions count as abstentions and missed high-priority predictions when appropriate. Empty denominators are displayed as unavailable. Human-rated comparisons are observational and may be influenced by review context.

To exercise the offline labeled-fixture metric harness:

```sh
npm run ai:evaluate
```

By default the harness uses clearly labeled synthetic example predictions, not live model outputs. To compare actual paired predictions generated independently on the same fixtures, provide a file with one object per fixture ID, containing `id`, `baseline` and `withMemory` priorities:

```sh
npm run ai:evaluate -- /absolute/path/to/predictions.json
```

The reference cases are in `server/tests/fixtures/priority-evaluation.json`. This command performs no provider calls. Preserve the reference labels separately from the inference input when conducting a held-out evaluation.

Run `npm run db:migrate` with the application stopped to create the memory table and AI provenance column.

## Scan reports and export

Use **Scans → History** or a scan detail to delete a completed, failed or cancelled scan after confirmation. Deletion removes its scanner runs, findings, report data, AI assessments and linked feedback in one transaction. Independent project notes and other scans remain available. Running scans and active AI requests must finish first. Aggregate AI usage is retained separately for daily budget accounting.

Open **Scans** or **Reports** and select a terminal scan (completed, failed or cancelled). It summarizes saved findings by severity and human review status, identifies incomplete scans, and compares against the previous terminal scan on the same project and branch. Only pairs of completed scanner runs with the same scanner version and adapter revision, without recorded check exceptions, are comparable. The comparison uses scanner-specific fingerprints and shows new, unchanged and not-observed findings; absence is not evidence that a vulnerability was fixed. Coverage changes or rule changes can affect the comparison.

Use **Markdown** or **JSON** to download a local report. Scanner coverage metrics, category counts, comparison detail links and AI assessment metadata are available in the report view. Vulnerabilities can be filtered by scanner and show original severity and provenance. Both formats contain scan/branch/commit metadata, scanner outcomes, findings with original and normalized severity, human verdicts, comparison results, and separate AI assessment metadata. JSON is versioned (`schemaVersion: 1`). The report excludes approved absolute source directories, raw evidence, free-text human notes, prompts, credentials and raw AI prose; credential-pattern redaction is applied to displayed metadata. Markdown fields are escaped to prevent raw HTML/Markdown injection. The authenticated API provides `GET /api/scans/:id/report` and `GET /api/scans/:id/report/export?format=json|markdown`. No report is sent to any external service, and partial scan results are explicitly marked.

See [architecture](architecture.md).

## Isolated web and mobile testing

The **Testing lab** page runs one specialized scanner at a time for a registered local asset. The platform never starts the target app, builds a mobile artifact, installs dependencies, or executes repository configuration. Configure an exact approved project and the corresponding test scope in the private root `.env` file:

```dotenv
APPROVED_PROJECT_ROOTS=["/your/canonical/test-project"]
APPSEC_LAB_TARGETS=[{"projectRoot":"/your/canonical/test-project","zapUrl":"http://127.0.0.1:9191/test","artifact":"artifacts/test.apk","expo":true}]
```

The ZAP asset selector lists registered local assets and marks those missing the target configuration for the selected mode. Select an asset to see its exact root and required configuration fields. Only configured targets can be scanned. All lab tools are disabled until configured. Use disposable isolated test environments with no production credentials, no sensitive test traffic and restricted outbound networking. The server accepts literal loopback HTTP endpoints with explicit high ports; the API/dev-server ports and configured scanner service ports cannot be test targets. Keys remain in the private server configuration.

- **OWASP ZAP:** prepare a dedicated local ZAP daemon with a fresh empty session, enabled passive rules, scope-only filtering disabled and an API key. Configure `ZAP_API_URL`, `ZAP_API_KEY` and `ZAP_VERSION` with its exact version. The approved URL must address an already running test app within the daemon's loopback environment. The adapter makes one GET via the API, disables redirect following, waits for the passive queue, checks the exact HTTP history and alert counts and imports redacted rule identifiers. ZAP 2.17 site-tree root placeholders are accepted only when they have no actual response, no request/response body and no latency; additional real HTTP requests are rejected. The default OWASP ZAP mode remains passive. Dispose of the session after each run. See [ZAP API](https://www.zaproxy.org/docs/api/).
- **Deployed website (HTTPS):** in Testing lab, select OWASP ZAP, choose Deployed website (HTTPS), select a registered asset, enter one public HTTPS URL and explicitly authorize the test. The API resolves public IPv4 DNS answers and pins the TLS connection to one validated address, with certificate validation, no redirects, no credentials or query strings, one GET, 20-second capture timeout and 512 KiB response limit. The captured response is imported into the dedicated isolated ZAP session as one in-memory HAR via the approved Import/Export add-on 0.22.0 with replay disabled. The ZAP egress isolation remains in place. The exact URL is saved with the scan and exported in reports. This passive mode requires a fresh ZAP session and covers one response only. Remote active attacks are excluded. Use a URL without sensitive path tokens.
- **Controlled crawl (`zap-crawl`):** configure `zapCrawlUrls` as an explicit list of up to ten same-origin URLs including `zapUrl`. The crawler follows only literal approved links, up to three link levels, using GET without redirect following, form submission or JavaScript execution.
- **Deployed website controlled crawl:** choose ZAP Crawl → Deployed website (HTTPS) in Testing Lab, select a registered asset, enter the seed HTTPS URL and one to nine additional distinct same-origin HTTPS URLs (or root-relative paths). Confirm the exact approved list. Only approved literal anchor links reached from the seed are fetched, with one GET per page and a maximum of three link levels. Each response is captured using the same public IPv4 DNS pinning, certificate validation, time and size limits as the remote passive scan, and independently imported as one HAR entry with replay disabled. Redirects, forms, scripts and unapproved URLs are excluded. The scan records the full approved scope and reports how many pages were actually visited.

- **Restricted active test (`zap-active`):** configure `zapActiveUrl` as one same-origin GET endpoint with one query parameter and `zapActiveIsolated: true` only after independently enforcing network isolation. Use a disposable test environment and provide separate active consent for each run. ZAP uses protected mode, one exact-path context, one reflected-XSS rule (40012), LOW strength, one thread, a one-minute scanner limit and monitored 100-request ceiling. The history is verified against the exact approved endpoint and parameter; out-of-scope traffic or incomplete output fails the run. The limit is monitored, so in-flight requests can occur before cancellation takes effect. No authentication or production targets.
- **MobSF:** prepare a dedicated disposable local instance with outbound networking disabled, synchronous static analysis enabled and bounded resources; configure `MOBSF_API_URL`, `MOBSF_API_KEY` and `MOBSF_VERSION`. Use a fresh instance with no scans. APK/IPA paths must be relative to the registered root, regular files without symlinks or hardlinks, ZIP-signature verified and at most 64 MiB. The adapter uploads the approved file, validates the upload hash, requests static analysis and the scorecard, checks the reported version, persists redacted observations and requests deletion of the uploaded copy on completion. It does not install or run the application. See [MobSF API implementation](https://github.com/MobSF/Mobile-Security-Framework-MobSF/blob/master/mobsf/MobSF/views/api/api_static_analysis.py).
- **Expo Doctor:** prepare a trusted local container image containing the exact version of the `expo-doctor` executable and the trusted Expo SDK matching the selected project lockfile. Configure `EXPO_DOCTOR_IMAGE` (digest-pinned image or local content ID already present locally), `EXPO_DOCTOR_VERSION`, `EXPO_DOCTOR_SDK_VERSION` and optionally `DOCKER_CLI_PATH`. The app uses the local Docker socket, no image pulls, no container networking, read-only filesystem, unprivileged user, resource limits and a read-only sanitized npm manifest/lock snapshot. The dependency must be Expo, with a synchronized npm lockfile. Project JavaScript, plugins, native files and installed dependencies are not mounted; diagnostics intentionally cover only the restricted snapshot and may report missing dependencies or offline checks. The recorded check totals and failure counts are diagnostic data rather than vulnerabilities. See [Expo Doctor](https://docs.expo.dev/develop/tools/#expo-doctor).

The app enforces explicit per-run lab consent and prohibits mixing lab scanners into static scans. Cancellation stops waiting for the local service; a remote process may still be running. When a service run is cancelled, fails or times out, stop and dispose of the dedicated lab before retrying. ZAP and MobSF isolation and resource containment must be established by the operator who runs those services. Static and lab scans have separate modes; lab fingerprint comparisons are disabled because environment/artifact identity can change. No tool or container image is downloaded automatically.

To prepare the optional Expo Doctor image after choosing an exact trusted Node base digest and Expo Doctor version, build the small local image below. This is a separate operator action that downloads the approved base and package; the platform itself performs no downloads.

```sh
docker build --build-arg NODE_IMAGE='node:22@sha256:<approved-base-digest>' \
  --build-arg DOCTOR_VERSION='<approved-expo-doctor-version>' \
  --build-arg DOCTOR_SDK_VERSION='<exact-locked-expo-version>' \
  -t appsec-expo-doctor -f tools/expo-doctor.Dockerfile tools
docker image inspect appsec-expo-doctor --format '{{.Id}}'
```

Set `EXPO_DOCTOR_IMAGE` to that exact `sha256:...` local image ID and `EXPO_DOCTOR_VERSION` to the chosen package version. Set `EXPO_DOCTOR_SDK_VERSION` to the exact SDK version in the image. For Colima, set `DOCKER_SOCKET_PATH` to the dedicated local Unix socket and `EXPO_DOCTOR_SNAPSHOT_ROOT` to a private canonical directory mounted read-only into that VM. The default socket is `/var/run/docker.sock`.


### Local ZAP validation on macOS

The dedicated Colima profile `appsec-lab` uses an internal Docker bridge and the official ZAP Bare image. The test target runs in the ZAP container's network namespace on `127.0.0.1:9191/test`. Docker ignores port publishing for internal networks, so `tools/zap-lab.sh` opens an authenticated SSH tunnel bound only to host loopback port 8090, preserving the isolated network.

After stopping or restarting the VM, use the existing profile and containers:

```sh
colima start appsec-lab --activate=false
docker --context colima-appsec-lab start appsec-lab-zap
docker --context colima-appsec-lab start appsec-lab-web
sh tools/zap-lab.sh isolate
sh tools/zap-lab.sh forward
```

The `isolate` command applies outbound filtering in the dedicated ZAP network namespace, permitting new IPv4 TCP connections only to the fixture at `127.0.0.1:9191`. Reapply after a container restart and before enabling active testing.

Open **Testing lab**, choose the applicable OWASP ZAP mode and the registered isolated fixture, review the exact URL and provide consent. ZAP requires a fresh dedicated session before each run. Testing Lab displays readiness and permits an explicitly confirmed reset of idle temporary ZAP history, while preserving saved AppSec reports. The reset is blocked while AppSec scans or ZAP scan activity are present. For this disposable test-only service, run `sh tools/zap-lab.sh reset` after reviewing the previous scan and when no scan is active. Its saved AppSec report remains available when the disposable ZAP session is reset. To close the host-only API tunnel, run `sh tools/zap-lab.sh close`.

The real test with ZAP 2.17.1 performed one approved GET request and returned five passive findings (two medium, three low), with 62 enabled passive rules. Expo Doctor 1.21.9 also completed 18 diagnostic checks on the restricted SDK 54 manifest snapshot (16 passed, 2 failed).


### Local MobSF validation on macOS

The existing `appsec-lab-mobsf` container runs MobSF 4.7.2 from the pinned official image on the internal `appsec-lab-isolated` Docker network. It uses API-only mode, synchronous static analysis, disabled MCP, domain reputation, VirusTotal and upstream proxy integration. The container runs as a non-root user with dropped capabilities, no host mounts, no published ports, and memory, CPU and PID limits. Its writable analysis directory is disposable.

Restart the existing dedicated container and establish its IPv4/IPv6 egress rules before opening the API tunnel:

```sh
colima start appsec-lab --activate=false
docker --context colima-appsec-lab start appsec-lab-mobsf
sh tools/mobsf-lab.sh forward
```

The helper verifies the internal network and basic container containment, blocks new non-loopback connections inside the MobSF network namespace, then opens an SSH forward on `127.0.0.1:8000`. Close it with `sh tools/mobsf-lab.sh close` before restarting the container and reapply the isolation by running `forward` again. The standard image health check targets the login page, which is unavailable in API-only mode; the platform checks the authenticated scans endpoint instead.

Configure the server with `MOBSF_API_URL=http://127.0.0.1:8000`, the private container API key and `MOBSF_VERSION=4.7.2`. In `APPSEC_LAB_TARGETS`, set `artifact` to the relative path of an authorized APK or IPA under its registered asset directory. Restart the backend after changes. Open **Testing lab → MobSF**, select the asset, review the artifact path and authorize the scan. Use a disposable instance with an empty scan list and recreate it after interrupted analysis.

The local validation used the intentionally vulnerable DIVA Android fixture already stored at `data/lab-fixture/artifacts/mobsf-test.apk` (SHA-256 `5cefc51fce9bd760b92ab2340477f4dda84b4ae0c5d04a8c9493e4fe34fab7c5`). MobSF 4.7.2 completed static analysis and returned 15 scorecard observations, including 14 reported findings (5 high, 7 medium, 1 info, 1 unclassified hotspot) and 1 secure observation. The adapter removed the uploaded copy after the run. The APK was never installed or executed.


### Local iOS IPA validation

Create a self-owned iOS device fixture using the locally installed Xcode iPhoneOS SDK. The script compiles an ARM64 UIKit application, adds a deliberately permissive App Transport Security setting for static detection, ad-hoc signs it and packages a real IPA. No provisioning profile, developer-account credential, external download or app execution is required.

```sh
sh tools/mobsf-ios-fixture.sh
```

The generated artifact is `data/lab-ios-fixture/artifacts/mobsf-test.ipa`. Add the canonical `data/lab-ios-fixture` directory to `APPROVED_PROJECT_ROOTS` and a separate `APPSEC_LAB_TARGETS` entry with `artifact` set to `artifacts/mobsf-test.ipa`, retaining existing entries. Register the new asset, start the isolated MobSF service using the previous section, restart the backend after configuration changes, then select **Testing lab → MobSF → AppSec iOS test fixture** and authorize the scan.

The actual validation with MobSF 4.7.2 and the Xcode 26.6 toolchain completed with three static scorecard observations: one high network observation, one medium Mach-O observation and one secure observation. The adapter removed the uploaded IPA after analysis; the saved AppSec report remained available. The device binary is a disposable static-analysis fixture with an ad-hoc signature, without a provisioning profile for device installation.

### Restricted MobSF Android dynamic testing

The optional `mobsf-dynamic` mode executes one exact, SHA-256-pinned Android APK and one approved existing activity in a disposable, independently isolated Android runtime. Configure `MOBSF_DYNAMIC_DEVICE` to the exact device identifier listed by the dedicated MobSF ADB server and set `MOBSF_DYNAMIC_ISOLATED=true` only after independently validating network isolation. The adapter verifies MobSF version, a single online emulator (Android API 23–30), an empty analysis database and no third-party device apps. It requires separate execution consent and validates the package and activity against the static preparation result. It runs only fixed MobSF APIs, verifies the app process, gathers the dynamic report and collects only aggregate runtime observations. It stops the analysis, removes the approved app from the disposable emulator and deletes the uploaded copy. Raw logcat, private file paths, screenshots and captured traffic are kept out of the platform database. On interruption, disconnect and recreate the disposable emulator and MobSF service before retrying. TLS active attacks and unrestricted ADB, Frida or shell commands are not exposed.

Use the official Android SDK command-line tools, Android Emulator, platform tools and the ARM64 AOSP Android 11 (API 30) system image. The operator must install them into `~/.local/share/appsec-android/android-sdk` before running `sh tools/android-lab.sh create` and `sh tools/android-lab.sh start`. The dedicated Android AVD and ADB key live under `~/.local/share/appsec-android/android-user`. Set the absolute `APPSEC_ANDROID_LAB_ROOT` environment variable before launching the helper if the lab is stored elsewhere. The macOS launcher is limited to the dedicated AVD and loopback ports; it applies a process-level outbound network restriction. Keep `start` and `bridge` running in separate terminals until the test finishes. Use the fixed commands below after the AVD boots:

```sh
sh tools/android-lab.sh bridge
# In another terminal:
sh tools/android-lab.sh connect
sh tools/android-lab.sh verify
sh tools/android-lab.sh prepare-frida
```

The local validation used Android Emulator 37.3.10, platform-tools 37.0.3, the AOSP Android 11 ARM64 image, MobSF 4.7.2 and Frida 17.23.3. The `prepare-frida` helper requires the verified official Frida binary at `~/.local/share/appsec-android/frida/frida-server-17.23.3-android-arm64` with SHA-256 `8887fb3dc84222416e2cdde706a10037c920df01d7858025168739d926c2fe17`. It verifies device isolation before preparing the guest with MobSF's own routines. On this AVD, Frida aborts when started with default preload optimization; the helper starts it with `--disable-preload` on guest loopback. The original verified release is available at [Frida 17.23.3](https://github.com/frida/frida/releases/tag/17.23.3). The app and MobSF container retain their outbound firewall rules. After each test, use `disconnect`, stop the foreground bridge if it remains running, and use `stop` to shut down the disposable AVD. The next `start` wipes its data. The platform itself never downloads an emulator or executes arbitrary commands.

In the approved lab asset's `APPSEC_LAB_TARGETS` entry, retain the existing relative `artifact` APK path and add `dynamicAndroid` with its exact `sha256`, `packageName`, and fully qualified `activity`. Restart the backend and select **Testing lab → MobSF Dynamic**. A completed dynamic report shows runtime counts separately from static findings. This initial bounded test observes execution and does not infer a vulnerability from the presence of files or URLs. A missing or unreachable emulator leaves the scanner unavailable.


The real DIVA validation (scan `bfe4b68f-9ddb-4785-a802-343e154a360a`) completed via MobSF 4.7.2 in the verified emulator. The fixed activity launch and process check observed one running application process, 11 URL references and one SQLite database file in the dynamic report. MobSF logged an activity screenshot capture but returned no indexed screenshot for this single-activity session. The scanner records zero classified vulnerability findings for this narrow execution test. The app was stopped and uninstalled, the uploaded copy was deleted, and the empty MobSF scan list was verified. The two failed preparation attempts remain in history with failure status.

### Vulnerability management and CVE monitor

Choose any earlier and later finished static scans from the same project using the Baseline scan and Current scan selectors. By default the baseline is the previous scan of the same branch. Explicit comparisons between branches are read-only and cannot resolve findings. Downloaded reports include the selected baseline and its identity. Report comparison shows detailed lists of new, still-present and no-longer-observed findings, with searchable package/rule/location metadata and links to the original and current observations. For npm audit only, a unique matching package, rule and dependency location can retain a finding across package version changes; ambiguous occurrences remain fingerprint-based. Security gates and vulnerability workflow identity continue to use their existing fingerprint matching. No-longer-observed findings require review before resolution. In the comparison view, select individual findings, the visible page, or up to 150 eligible filtered findings and choose Mark as resolved. The server rechecks the comparison and latest scanner observation, refuses stale workflow revisions or still-reported dependency rules, and records the existing vulnerability workflow and audit history atomically.

**Dashboard → Project security trend** displays historical static scanner findings for each project and branch. Select all scanners or a single scanner to see total and high/critical findings per scan. Lines connect complete measurements with identical scanner coverage, versions and adapter revisions; dashed segments skip intervening incompatible or incomplete scans. Completed clean runs record zero. Percentage changes compare the latest measurement with the first and previous measurements of matching coverage. A zero baseline with new findings has no defined percentage. Counts reflect recorded scanner findings, including overlapping observations, independently of human workflow status. Each history row links to its scan report.

**ZAP finding details:** Open a saved ZAP report and select a finding. Rule names, impacts and remediation guidance are derived from a local catalog covering the approved passive rules and reflected-XSS rule, with an official ZAP documentation link. New scans record the authorized endpoint without query values, validated alert references, allowed HTTP header names, and whether evidence was reported. Raw payloads, response bodies, scanner prose and header values are excluded from finding storage and exports. Historical scans receive rule-level guidance and any recorded scan URL; evidence and alert variants missing from history remain unavailable. Use **Propose AI fix** to prepare a draft for the optional AI agent. The reviewed metadata includes the rule guidance and recorded non-sensitive evidence metadata, with no endpoint URL or source files. Model inference requires the existing approval workflow; proposals are advisory and require review before modification or retesting.

The Vulnerabilities workspace groups recorded static findings by asset, branch, scanner and fingerprint. Human remediation status, priority, assignee and notes persist independently of scanner review and AI assessments. Lab findings are scoped to each scan. A comparable retest can show that a fingerprint was not observed, while failed, partial or version-incompatible retests are inconclusive. Human review is required to resolve an issue. Deleting a scan removes its observations from the inventory; project-level workflow metadata can be reused if the same fingerprint reappears.

CVE monitor groups actual CVE identifiers from dependency scanner output (including OSV aliases), with links to evidence, latest attempt and last successful coverage. Select an authorized asset to prepare a new OSV-Scanner or npm audit run. The standard scan form requires explicit network consent and, for GitHub, separate fetch consent. Refreshes are on demand and use the registered source and existing scanner restrictions. Advisory results reflect the last recorded scan and are not a live feed. Apply database migration `0005` when upgrading an existing installation (`npm run db:migrate`).

#### Advanced vulnerability management (8.1)

Manage remediation status, priority, assignee, due date and reason in the finding inventory. Workflow changes are recorded with previous and current values, including reopening resolved findings. Accepting risk requires a reason. Bulk updates (up to 50 selected findings) are atomic, validate the selected identities and detect conflicting edits. Asset criticality and available scanner-reported CVSS contribute to a transparent suggested priority; the human-assigned priority is independent. A due date becomes overdue after the selected local calendar day for open/in-progress findings.

The scanner timeline shows recorded attempts in the same project/branch/scanner scope, including failures and comparable absence, and counts reappearances after comparable absence. A resolved finding still observed by a scanner is flagged for human review and can be reopened explicitly. Lab artifacts retain individual scan scope. Deleting a scan removes its observations from the timeline; human workflow history remains associated with the tracked fingerprint. Existing workflow records are imported as an initial snapshot by migration `0006`. No external requests are added to the management endpoints; preparing a retest uses the existing authorized scan form and consent checks.

#### Scheduled CVE monitoring (8.2)

The CVE monitor can run OSV-Scanner on a registered asset every 6 hours, 24 hours or 7 days. Enabling or changing a schedule requires explicit recurring consent for dependency metadata transmission and, for GitHub, a separate consent for isolated fetches of the exact selected branch. The first run is due immediately. The local backend checks due schedules every 15 seconds, uses the existing scan queue, and runs at most one scheduled check at a time when the queue is idle. Missed intervals are coalesced after restart and pauses cancel in-progress scheduled checks. Reauthorization is performed for every check, and revoked source authorization disables the schedule. The local backend must be running; no OS job, external service, or wake-from-sleep task is installed.

The starting baseline includes CVEs already recorded by successful OSV checks within the same asset/branch. New scanner-reported CVE and package-name pairs generate durable local inbox alerts, including first detections when no baseline exists. Repeated observations, package version changes for a previously seen CVE/package pair, failed checks and incomplete checks do not generate duplicate alerts. The scanner records still show individual versions and evidence. The inbox and top-bar bell display unread alerts, which can be marked read. Alert history retains only validated advisory and dependency metadata. Deleting the scan removes its evidence link while preserving the monitoring record and deduplication history. Migration `0007` adds schedules, run history and observations; existing projects have no schedules enabled by default.

### Security Policies & Security Gates (9.1)

The DevSecOps navigation includes **Security policies** and **Security gates**. Each registered project may have its own versioned policy. Enable it explicitly, choose all reported findings or new fingerprints, specify maximum finding counts by severity (blank/unlimited), required static scanners, secret detection and incomplete coverage handling. Secret blocking requires a successful Gitleaks run. Required scanners must complete; optional incomplete coverage fails or remains inconclusive, according to the policy. Only a fully evaluated set of applicable checks can pass. Detector results, human verdicts, accepted risk and AI advice remain distinct.

New static scans bind to the enabled policy version at queue time and automatically record their gate result on completion, failure or cancellation. The previous terminal static scan on the same project and branch supplies the baseline for new-only limits; matching complete scanner versions and adapter scopes are required. Missing or incompatible baselines cannot produce a pass. Existing static scans can be manually evaluated against the current enabled policy. Saved verdicts retain their original policy version, baseline ID, checks and limited finding references. Repeated evaluation of the same scan/policy version returns its original record. Later versions create separate evaluations. Policy and gate history are stored locally, and scan reports include the gate in Markdown and JSON exports. Deleting a scan removes its bindings and evaluations while preserving project policy versions.

Apply migration `0008` before starting an upgraded backend (`npm run db:migrate`). Existing projects have no enabled policy until the user configures one. This milestone records local gate decisions; GitHub workflow enforcement and required status checks are a later integration. No repository code is executed or modified by a policy evaluation.

### GitHub Actions Integration (9.2)

#### Read-only installation check

Open **DevSecOps → GitHub Actions**, generate the YAML with your reviewed project settings and copy or download it. Open the GitHub editor to review the target repository and branch and add the file manually. If it already exists, inspect it in GitHub before changing anything. Use a pull request and review the diff before merging. Saving the YAML on GitHub can trigger jobs and consume Actions minutes. This application does not create commits, activate workflows, change required checks or trigger jobs.

Check the consent box for one read of the selected repository. The server contacts only api.github.com using GET, without redirects or background polling. No local policy, YAML, code or import is sent. Public assets can be read anonymously subject to API limits. For private repositories, use APPSEC_GITHUB_TOKEN in the server environment with repository-specific Contents: read and Actions: read plus standard metadata access. No write permission is needed. A 404 may indicate missing permission.

The file check reads the authorized branch and compares exact bytes against a fresh server export when available. Formatting alone can produce a difference. Workflow status and up to 20 recent branch runs are shown when the approved branch is the GitHub default branch. The branch filter can exclude pull requests from other head branches. The summary match checks run, attempt, repository, revision and event. It does not authenticate the artifact or prove that a particular file ran. Check the original attempt on GitHub, especially for pull requests where the merge SHA may differ from the head SHA.


Open **DevSecOps → GitHub Actions** and select a registered GitHub asset still present in `APPROVED_GITHUB_REPOS`. Create an enabled all-findings security policy, then select npm audit, Semgrep and/or Gitleaks. All required scanners must be included (including Gitleaks for secret blocking). Policies requiring OSV, Trivy or comparisons with previous scans cannot be exported yet.

1. Make the reviewed AppSec engine revision containing the CI runner available to GitHub: use a public engine repository, or the audited repository itself if it contains the engine at a trusted commit. Enter its repository and full 40-character commit SHA. A separate private engine repository requires additional GitHub access configuration and is outside this initial workflow.
2. Explicitly approve GitHub-hosted execution and npm registry access when npm audit is selected. Generate and download `appsec-security.yml`. Generation is local and does not contact GitHub or change repositories.
3. Review the YAML and add it to `.github/workflows/appsec-security.yml` in the authorized target repository. Push, pull request and manual dispatch will run `AppSec Security Gate` on an isolated GitHub-hosted Ubuntu runner. Pull requests scan the GitHub merge SHA. The generated job grants only `contents: read`, uses full action commit pins, disables credential persistence, submodules, LFS and caching, and installs the trusted engine separately before checking out the audit target. No target dependencies or lifecycle scripts are run. The trusted engine's native SQLite dependency is rebuilt and selected scanner versions are provisioned from their official sources.
4. Review the outcome in Actions. Exit codes `0`, `1`, `2` mean passed, failed, and inconclusive/operational error respectively. Both nonzero outcomes fail the job. Protect workflow files and engine pins with reviewed changes and, when ready, configure the job as a required check in GitHub branch rules. Contributors able to edit workflows can change the controls, so repository-level enforcement matters. GitHub-hosted execution uses your account's Actions quota.
5. Download and unpack `appsec-gate-<run-id>-<attempt>` in Actions. Import only `appsec-ci-result.json` on the integration screen. The artifact has counts, fixed check labels, scanner status/version, policy ID/version and exact commit IDs, with a seven-day retention request. It excludes source code, raw scanner output, file names and finding evidence. The imported summary is explicitly **unverified** and separate from real local scans and gates. Reimport of the same attempt is idempotent and conflicting summaries are rejected. GitHub remains the source of truth for the run's actual conclusion. An infrastructure failure before the gate may have no summary artifact.

New policy versions require regenerating and updating the workflow. The CI runner uses the existing scan and gate services with a temporary in-memory database and never calls the local API. No new runtime dependencies or GitHub credentials are required by the generator. Apply the local database migration with `npm run db:migrate` before using CI history. SARIF, automatic synchronization and cross-commit regression comparison are subsequent extensions.

## Fix verification

After upgrading, back up SQLite, apply `npm run db:migrate` and restart the API. Existing scans remain available as baselines.

1. Choose **Vulnerabilities → Retest original scan**, **Scan findings → Retest scan**, or **Scans → Retest scan** for a finished static run. The review uses the same asset, branch and full original scanner selection. A local scan reads the current working tree. GitHub fetches the current tip of the approved branch and records its commit. Inspect tool versions before launch. Give fresh consent whenever network access is required. Lab tests need separate scope and consent in Testing Lab.
2. After **Run retest**, the scan keeps its original baseline ID even when other scans intervene. **Scan comparison** shows revisions, compatible versions and coverage gaps. Select another earlier static baseline to investigate a different interval. Cross-branch results are read-only.
3. Review findings that are still present, absent, new, returning after a compatible absence or unverified. A partial check, missing run, changed adapter or incompatible version cannot prove absence. A completed check only speaks for its own scanner. Dependency changes may retain the same advisory at the same installation location. A drop in findings alone does not confirm remediation.
4. Review the suggested selection, clear or adjust it, then confirm **Mark as resolved**. Only the latest eligible same-branch results pass the transactional recheck. Accepted risks require deliberate selection. A concurrent edit or a newer attempt can invalidate the batch. Workflow history retains the confirmation time, both scan IDs and available revisions. Reappearance preserves the previous human verdict until deliberately reopened.

Scan verification uses stored scanner evidence and requires no AI provider. Markdown and JSON exports include comparison coverage, revisions and reappearance information.
