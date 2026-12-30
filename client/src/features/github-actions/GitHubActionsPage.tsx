import { ActionsStatus, AttemptCheck } from "./ActionsStatus";
import { useEffect, useState } from "react";
import { Download, ExternalLink, GitBranch, Upload } from "lucide-react";
import {
  ciScanners,
  ciResultSchema,
  ciWorkflowInputSchema,
  type CiWorkflowInput,
  type SecurityPolicy,
} from "@appsec/shared";
import { githubActionsApi, securityApi, type Project } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  field,
  primary,
  secondary,
} from "../../components/ui";
import type { Page, RouteParams } from "../../app/navigation";

type Navigate = (page: Page, params?: RouteParams) => void;
type Scanner = CiWorkflowInput["scanners"][number];
type Export = Awaited<ReturnType<typeof githubActionsApi.workflow>>;
type History = Awaited<ReturnType<typeof githubActionsApi.history>>;

function downloadWorkflow(result: Export) {
  const url = URL.createObjectURL(
    new Blob([result.yaml], { type: "text/yaml" }),
  );
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = result.filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function WorkflowEditor({
  onGenerated,
  project,
  policy,
  navigate,
}: {
  project: Project;
  onGenerated: (input?:CiWorkflowInput)=>void;
  policy: SecurityPolicy | null;
  navigate: Navigate;
}) {
  const [engineRepository, setEngineRepository] = useState("");
  const [engineCommit, setEngineCommit] = useState("");
  const [scanners, setScanners] = useState<Scanner[]>(
    ciScanners.filter(
      (id) =>
        policy?.config.requiredScanners.includes(id) ||
        (id === "gitleaks" && policy?.config.blockSecrets),
    ),
  );
  const [authorized, setAuthorized] = useState(false);
  const [networkConsent, setNetworkConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copied,setCopied]=useState(false);
  const [result, setResult] = useState<Export>();
  const incompatible =
    policy?.config.findingScope === "new" ||
    policy?.config.requiredScanners.some(
      (id) => !ciScanners.some((scanner) => scanner === id),
    );
  const input = ciWorkflowInputSchema.safeParse({
    policyId: policy?.id,
    engineRepository: engineRepository.trim().toLowerCase(),
    engineCommit: engineCommit.trim().toLowerCase(),
    scanners,
    authorized,
    networkConsent,
  });
  const complete =
    policy?.config.requiredScanners.every((id) =>
      scanners.some((scanner) => scanner === id),
    ) &&
    (!policy.config.blockSecrets || scanners.includes("gitleaks"));
  const change = () => {
    onGenerated();
    setCopied(false);
    setResult(undefined);
    setError("");
  };
  async function generate() {
    if (!input.success || !policy?.enabled || !complete) return;
    setBusy(true);
    setError("");
    setResult(undefined);
    onGenerated();
    setCopied(false);
    try {
      setResult(await githubActionsApi.workflow(project.id, input.data));
      onGenerated(input.data);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Workflow generation failed",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel
      title="Configure workflow"
      description="Export a GitHub-hosted static audit bound to your current project policy."
      action={
        <button
          className={secondary}
          onClick={() => navigate("policies", { projectId: project.id })}
        >
          Security policy
        </button>
      }
    >
      {!policy?.enabled ? (
        <EmptyState
          title="An enabled security policy is required"
          description="Create or enable a project policy before generating a workflow."
        />
      ) : (
        <>
          <div className="mb-5 flex flex-wrap items-center gap-2 text-sm">
            <Badge value="enabled" />
            <span>Policy v{policy.version}</span>
            <span className="text-slate-400">
              ·{" "}
              {policy.config.findingScope === "all"
                ? "All findings"
                : "New findings"}
            </span>
          </div>
          {incompatible ? (
            <ErrorNotice message="CI supports all-findings policies with npm audit, Semgrep and Gitleaks. Change the policy before generating a workflow." />
          ) : (
            <form
              className="space-y-5"
              onSubmit={(event) => {
                event.preventDefault();
                void generate();
              }}
            >
              <p className="text-sm text-slate-400">
                The engine must be available on GitHub at a reviewed commit
                containing the CI runner. Use a public engine repository or the
                selected repository itself. Its trusted dependencies are
                installed separately from the audited source.
              </p>
              <div className="grid gap-4 md:grid-cols-2">
                <label className="grid gap-2 text-sm">
                  Trusted engine repository
                  <input
                    className={field}
                    placeholder="owner/security-ai-agent"
                    value={engineRepository}
                    disabled={busy}
                    onChange={(event) => {
                      setEngineRepository(event.target.value);
                      change();
                    }}
                  />
                </label>
                <label className="grid gap-2 text-sm">
                  Trusted engine commit SHA
                  <input
                    className={`${field} font-mono`}
                    placeholder="40-character commit SHA"
                    maxLength={40}
                    value={engineCommit}
                    disabled={busy}
                    onChange={(event) => {
                      setEngineCommit(event.target.value);
                      change();
                    }}
                  />
                </label>
              </div>
              <fieldset className="space-y-2" disabled={busy}>
                <legend className="mb-2 text-sm font-medium">
                  Static scanners
                </legend>
                <div className="flex flex-wrap gap-3">
                  {ciScanners.map((id) => {
                    const required =
                      policy.config.requiredScanners.includes(id) ||
                      (id === "gitleaks" && policy.config.blockSecrets);
                    return (
                      <label
                        key={id}
                        className="flex items-center gap-2 rounded-lg border border-slate-700 p-3 text-sm"
                      >
                        <input
                          type="checkbox"
                          checked={scanners.includes(id)}
                          disabled={required || busy}
                          onChange={(event) => {
                            setScanners((previous) =>
                              event.target.checked
                                ? [...previous, id]
                                : previous.filter((item) => item !== id),
                            );
                            setNetworkConsent(false);
                            change();
                          }}
                        />
                        {id}
                        {required && (
                          <span className="text-xs text-slate-400">
                            Required
                          </span>
                        )}
                      </label>
                    );
                  })}
                </div>
              </fieldset>
              {scanners.includes("npm-audit") && (
                <label className="flex items-start gap-3 text-sm">
                  <input
                    className="mt-1"
                    type="checkbox"
                    checked={networkConsent}
                    disabled={busy}
                    onChange={(event) => {
                      setNetworkConsent(event.target.checked);
                      change();
                    }}
                  />
                  <span>
                    I approve npm audit requests to the npm registry, which can
                    disclose dependency information.
                  </span>
                </label>
              )}
              <label className="flex items-start gap-3 text-sm">
                <input
                  className="mt-1"
                  type="checkbox"
                  checked={authorized}
                  disabled={busy}
                  onChange={(event) => {
                    setAuthorized(event.target.checked);
                    change();
                  }}
                />
                <span>
                  I authorize scanning this repository on GitHub-hosted runners
                  and trust the pinned engine commit. The workflow runs on push,
                  pull request and manual dispatch, including merge revisions.
                </span>
              </label>
              <ErrorNotice message={error} />
              <button
                className={primary}
                type="submit"
                disabled={busy || !input.success || !complete}
              >
                <GitBranch size={16} />
                {busy ? "Generating…" : "Generate workflow"}
              </button>
            </form>
          )}
          {result && (
            <div className="mt-6 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-medium">
                  .github/workflows/{result.filename}
                </h3>
                <button
                  className={secondary}
                  onClick={() => downloadWorkflow(result)}
                >
                  <Download size={16} /> Download YAML
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                <button className={secondary} onClick={()=>{
                  void Promise.resolve().then(()=>navigator.clipboard.writeText(result.yaml))
                    .then(()=>setCopied(true))
                    .catch(()=>setError("Clipboard unavailable. Use Download YAML."));
                }}>{copied ? "Copied" : "Copy YAML"}</button>
                <a className={secondary} target="_blank" rel="noopener noreferrer"
                  href={`https://github.com/${project.sourceReference}/new/${project.defaultBranch?.split("/").map(encodeURIComponent).join("/")}?filename=.github%2Fworkflows%2Fappsec-security.yml`}>
                  Open GitHub editor <ExternalLink size={14}/>
                </a>
              </div>
              <p className="text-xs text-amber-300">Review the file before committing it on GitHub. A push may start CI and consume runner minutes. No automatic publication.</p>
              <pre className="max-h-80 overflow-auto rounded-lg border border-slate-700 bg-slate-950 p-4 text-xs leading-relaxed text-slate-300 whitespace-pre">
                {result.yaml}
              </pre>
              <ol className="list-decimal space-y-2 pl-5 text-sm text-slate-400">
                <li>
                  Review and add the downloaded file to the authorized
                  repository.
                </li>
                <li>
                  Open the repository Actions tab and run AppSec Security.
                </li>
                <li>
                  Protect the workflow and engine revision through code review.
                  Configure AppSec Security Gate as a required check in GitHub
                  branch rules when ready.
                </li>
                <li>
                  Download the gate artifact and import its JSON summary below.
                </li>
              </ol>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

function PipelineHistory({ project, currentId, onImported }: { project: Project; currentId?:string; onImported:()=>void }) {
  const [history, setHistory] = useState<History>();
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let active = true;
    void githubActionsApi
      .history(project.id, offset)
      .then((result) => {
        if (active) setHistory(result);
      })
      .catch(() => {
        if (active) setError("Could not load pipeline history");
      });
    return () => {
      active = false;
    };
  }, [project.id, offset, revision]);
  async function importFile(file?: File) {
    if (!file) return;
    setBusy(true);
    setError("");
    try {
      if (file.size > 16000) throw new Error("Summary exceeds the 16 KB limit");
      const parsed = ciResultSchema.safeParse(JSON.parse(await file.text()));
      if (!parsed.success) throw new Error("Invalid AppSec CI summary");
      await githubActionsApi.importResult(project.id, parsed.data);
      onImported();
      setOffset(0);
      setRevision((value) => value + 1);
    } catch (error) {
      setError(
        error instanceof SyntaxError
          ? "Invalid JSON summary"
          : error instanceof Error
            ? error.message
            : "Import failed",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel
      title="Imported CI runs"
      description="Manually imported summaries are unverified records of external runs. Open GitHub to verify their provenance."
      action={
        <label className={secondary}>
          <Upload size={16} />
          {busy ? "Importing…" : "Import JSON"}
          <input
            type="file"
            accept=".json,application/json"
            className="sr-only"
            disabled={busy}
            onChange={(event) => {
              void importFile(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </label>
      }
    >
      <ErrorNotice message={error} />
      {!history ? (
        <Loading />
      ) : history.records.length === 0 ? (
        <EmptyState title="No CI summaries imported" />
      ) : (
        <div className="space-y-3">
          {history.records.map((record) => (
            <details
              key={record.id}
              className="rounded-lg border border-slate-700 p-3"
            >
              <summary className="cursor-pointer">
                <span className="inline-flex flex-wrap items-center gap-3 text-sm">
                  <Badge value={record.result.outcome} />
                  <span>
                    Run {record.result.runId} / {record.result.runAttempt}
                  </span>
                  <span className="font-mono text-slate-400">
                    {record.result.revision.slice(0, 12)}
                  </span>
                  <span>Policy v{record.result.policyVersion}</span>
                  <span className={record.result.policyId===currentId ? "text-teal-300" : "text-amber-300"}>
                    {record.result.policyId===currentId ? "Current rules" : "Different or inactive policy"}
                  </span>
                  <span className="text-xs text-amber-300">
                    Imported · unverified
                  </span>
                </span>
              </summary>
              <div className="mt-3 space-y-2 text-sm text-slate-400">
                <p>
                  Event {record.result.event} · Imported{" "}
                  {new Date(record.importedAt).toLocaleString()}
                </p>
                <p className="break-all font-mono">
                  Commit {record.result.revision}
                </p>
                <p className="break-all font-mono">
                  Engine {record.result.engineCommit}
                </p>
                <AttemptCheck project={project} id={record.id}/>
                {record.result.scanners.map((scanner) => (
                  <p key={scanner.id}>
                    {scanner.id} · {scanner.version ?? "unknown"} ·{" "}
                    <Badge value={scanner.status} />
                  </p>
                ))}
                {record.result.checks.map((check, index) => (
                  <p key={`${check.code}-${index}`}>
                    {check.label} · <Badge value={check.outcome} />{" "}
                    {check.actual !== null &&
                      `${check.actual} / ${check.limit ?? "—"}`}
                  </p>
                ))}
              </div>
            </details>
          ))}
          <div className="flex items-center gap-3 text-sm">
            <button
              className={secondary}
              disabled={offset === 0}
              onClick={() => setOffset((value) => Math.max(0, value - 50))}
            >
              Previous
            </button>
            <span>
              {offset + 1}–{Math.min(offset + 50, history.total)} of{" "}
              {history.total}
            </span>
            <button
              className={secondary}
              disabled={offset + 50 >= history.total}
              onClick={() => setOffset((value) => value + 50)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </Panel>
  );
}

function ProjectIntegration({
  project,
  navigate,
}: {
  project: Project;
  navigate: Navigate;
}) {
  const [expected,setExpected]=useState<CiWorkflowInput>();
  const [importRevision,setImportRevision]=useState(0);
  const [policy, setPolicy] = useState<SecurityPolicy | null>();
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void securityApi
      .policies(project.id)
      .then((result) => {
        if (active) setPolicy(result.current);
      })
      .catch(() => {
        if (active) setError("Could not load security policy");
      });
    return () => {
      active = false;
    };
  }, [project.id]);
  return (
    <>
      <ErrorNotice message={error} />
      {policy === undefined ? (
        <Loading />
      ) : (
        <WorkflowEditor onGenerated={setExpected} project={project} policy={policy} navigate={navigate} />
      )}
      <ActionsStatus key={project.id+":"+importRevision} project={project} expected={expected}/>
      {policy !== undefined && <PipelineHistory onImported={()=>setImportRevision(n=>n+1)} project={project} currentId={policy?.enabled ? policy.id : undefined} />}
    </>
  );
}

export function GitHubActionsPage({
  projects,
  initialProject,
  navigate,
}: {
  projects: Project[];
  initialProject?: string;
  navigate: Navigate;
}) {
  const github = projects.filter((project) => project.sourceType === "github");
  const [selected, setSelected] = useState(initialProject ?? "");
  const project = github.find((item) => item.id === selected) ?? github[0];
  return (
    <div className="space-y-5">
      <Panel
        title="GitHub repository"
        description="Configure CI for explicitly authorized GitHub assets."
      >
        {project ? (
          <div className="flex flex-wrap items-end gap-3">
            <label className="grid flex-1 gap-2 text-sm">
              Asset
              <select
                className={field}
                value={project.id}
                onChange={(event) => setSelected(event.target.value)}
              >
                {github.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name} · {item.sourceReference}
                  </option>
                ))}
              </select>
            </label>
            <a
              className={secondary}
              href={`https://github.com/${project.sourceReference}/actions`}
              target="_blank"
              rel="noreferrer"
            >
              GitHub Actions <ExternalLink size={15} />
            </a>
          </div>
        ) : (
          <EmptyState
            title="No GitHub assets"
            description="Register an authorized GitHub repository to configure CI."
            action={
              <button className={primary} onClick={() => navigate("assets")}>
                Register asset
              </button>
            }
          />
        )}
      </Panel>
      {project && (
        <ProjectIntegration
          key={project.id}
          project={project}
          navigate={navigate}
        />
      )}
    </div>
  );
}
