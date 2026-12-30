import { useEffect, useState } from "react";
import {
  ArrowRight,
  ShieldCheck,
  ShieldAlert,
  ShieldQuestion,
  Save,
  ClipboardCheck,
} from "lucide-react";
import {
  gateSeverities,
  staticPolicyScanners,
  type GateOverview,
  type GateHistoryFilter,
  type GateEvaluation,
  type ScanGate,
  type SecurityPolicy,
  type SecurityPolicyConfig,
  type SecurityPolicyInput,
  type policyHistorySchema,
} from "@appsec/shared";
import type { z } from "zod";
import type { Page, RouteParams } from "../../app/navigation";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  field,
  primary,
  secondary,
  formatDate,
  scannerNames,
} from "../../components/ui";
import { securityApi, type Project, type Scan } from "../../lib/audit";

const defaultConfig: SecurityPolicyConfig = {
  findingScope: "all",
  limits: {
    critical: 0,
    high: 0,
    medium: null,
    low: null,
    info: null,
    unknown: null,
  },
  requiredScanners: ["npm-audit", "semgrep", "gitleaks"],
  blockSecrets: true,
  blockIncomplete: true,
};
const message = (error: unknown) =>
  error instanceof Error ? error.message : "Security policy request failed";
const assetName = (projects: Project[], id: string) =>
  projects.find((project) => project.id === id)?.name ?? "Registered asset";
type Navigate = (page: Page, params?: RouteParams) => void;
type PolicyHistory = z.infer<typeof policyHistorySchema>;

function PolicyChanges({current,config,enabled}:{
  current:SecurityPolicy;config:SecurityPolicyConfig;enabled:boolean;
}) {
  const before=current.config;
  const changes:string[]=[];
  if(current.enabled!==enabled) changes.push(enabled?"Enable policy":"Disable policy");
  if(before.findingScope!==config.findingScope) changes.push(`Scope: ${before.findingScope} → ${config.findingScope}`);
  for(const severity of gateSeverities){
    if(before.limits[severity]!==config.limits[severity]){
      changes.push(`${severity}: ${before.limits[severity]??"unlimited"} → ${config.limits[severity]??"unlimited"}`);
    }
  }
  for(const scanner of staticPolicyScanners){
    const was=before.requiredScanners.includes(scanner);
    const now=config.requiredScanners.includes(scanner);
    if(was!==now) changes.push((now?"Require ":"Stop requiring ")+scannerNames[scanner]);
  }
  if(before.blockSecrets!==config.blockSecrets) changes.push(config.blockSecrets?"Block reported secrets":"Remove secret check");
  if(before.blockIncomplete!==config.blockIncomplete) changes.push(config.blockIncomplete?"Incomplete coverage → fail":"Incomplete coverage → inconclusive");
  if(!changes.length) return <p className="text-sm text-slate-400">No changes from v{current.version}.</p>;
  return <section className="rounded-lg border border-slate-700 p-3 text-sm">
    <strong>Changes from v{current.version}</strong>
    <ul className="mt-2 list-inside list-disc">{changes.map(change=><li key={change}>{change}</li>)}</ul>
  </section>;
}

function PolicyEditor({
  projectId,
  current,
  draft,
  onSaved,
}: {
  projectId: string;
  current: SecurityPolicy | null;
  draft?: SecurityPolicy;
  onSaved: () => void;
}) {
  const [enabled, setEnabled] = useState(draft?.enabled ?? current?.enabled ?? true);
  const [config, setConfig] = useState<SecurityPolicyConfig>(
    draft?.config ?? current?.config ?? defaultConfig,
  );
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [preview,setPreview] = useState<Awaited<ReturnType<typeof securityApi.preview>>>();
  const [saved, setSaved] = useState(false);
  return (
    <form
      className="space-y-5"
      onChange={() => {setPreview(undefined);setSaved(false);}}
      onSubmit={(event) => {
        event.preventDefault();
        setBusy(true);
        setError("");
        setSaved(false);
        const input: SecurityPolicyInput = {
          enabled,
          config,
          expectedVersion: current?.version ?? null,
        };
        void securityApi
          .savePolicy(projectId, input)
          .then(() => {
            setSaved(true);
            onSaved();
          })
          .catch((error) => setError(message(error)))
          .finally(() => setBusy(false));
      }}
    >
      <fieldset disabled={busy} className="min-w-0 space-y-5">
      <label className="flex items-start gap-3 rounded-xl border border-teal-700/40 bg-teal-950/20 p-4 text-sm">
        <input
          className="mt-1"
          type="checkbox"
          checked={enabled}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        <span>
          <strong className="block text-slate-100">
            Enable policy for future static scans
          </strong>
          <span className="mt-1 block text-xs text-slate-400">
            The policy version in force when a scan is queued is retained for
            its automatic evaluation. Disabling creates a new revision.
          </span>
        </span>
      </label>
      <div>
        <h3 className="mb-2 text-sm font-semibold">Finding limits</h3>
        <label className="block text-sm">
          Evaluate
          <select
            className={field}
            value={config.findingScope}
            onChange={(event) =>
              setConfig({
                ...config,
                findingScope: event.target
                  .value as SecurityPolicyConfig["findingScope"],
              })
            }
          >
            <option value="all">All reported findings</option>
            <option value="new">
              New findings compared with previous scan
            </option>
          </select>
        </label>
        <p className="mt-2 text-xs text-slate-400">
          New finding checks require a successful comparable scan of the same
          project and branch. Unavailable comparisons are inconclusive or
          blocked by the coverage rule.
        </p>
        <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-3">
          {gateSeverities.map((severity) => (
            <label
              key={severity}
              className="rounded-lg border border-slate-700/80 p-3 text-xs"
            >
              <Badge value={severity} />
              <span className="mt-2 block text-slate-400">
                Maximum allowed (empty = unlimited)
              </span>
              <input
                aria-label={`Maximum ${severity} findings`}
                className={field}
                type="number"
                min={0}
                max={1000000}
                step={1}
                placeholder="Unlimited"
                value={config.limits[severity] ?? ""}
                onChange={(event) =>
                  setConfig({
                    ...config,
                    limits: {
                      ...config.limits,
                      [severity]:
                        event.target.value === ""
                          ? null
                          : Number(event.target.value),
                    },
                  })
                }
              />
            </label>
          ))}
        </div>
      </div>
      <div>
        <h3 className="mb-2 text-sm font-semibold">Required static scanners</h3>
        <div className="grid gap-2 sm:grid-cols-2">
          {staticPolicyScanners.map((id) => (
            <label
              key={id}
              className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-950/20 p-3 text-sm"
            >
              <input
                type="checkbox"
                checked={config.requiredScanners.includes(id)}
                onChange={(event) =>
                  setConfig({
                    ...config,
                    requiredScanners: event.target.checked
                      ? [...config.requiredScanners, id]
                      : config.requiredScanners.filter((value) => value !== id),
                  })
                }
              />
              {scannerNames[id]}
            </label>
          ))}
        </div>
        <p className="mt-2 text-xs text-slate-400">
          A missing or incomplete required scanner fails the gate. Policies do
          not start tools or approve network access.
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="flex items-start gap-2 rounded-xl border border-slate-700 p-3 text-sm">
          <input
            className="mt-1"
            type="checkbox"
            checked={config.blockSecrets}
            onChange={(event) =>
              setConfig({ ...config, blockSecrets: event.target.checked })
            }
          />
          <span>
            <strong className="block">Block reported secrets</strong>
            <span className="mt-1 block text-xs text-slate-400">
              Requires a completed Gitleaks run, even when it is not otherwise
              required.
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2 rounded-xl border border-slate-700 p-3 text-sm">
          <input
            className="mt-1"
            type="checkbox"
            checked={config.blockIncomplete}
            onChange={(event) =>
              setConfig({ ...config, blockIncomplete: event.target.checked })
            }
          />
          <span>
            <strong className="block">Fail on incomplete coverage</strong>
            <span className="mt-1 block text-xs text-slate-400">
              Otherwise an incomplete result remains inconclusive and cannot
              pass.
            </span>
          </span>
        </label>
      </div>
      <p className="text-xs text-slate-400">
        Thresholds use deterministic scanner findings, grouped by scanner and
        fingerprint. Human review, accepted risks and AI advice remain separate.
      </p>
      <ErrorNotice message={error} />
      {saved && (
        <p role="status" className="text-sm text-teal-300">
          Policy revision saved.
        </p>
      )}
      </fieldset>
      {current && <PolicyChanges current={current} config={config} enabled={enabled}/>}
      {draft && <p className="text-sm text-amber-300">Draft based on v{draft.version}. Saving creates a new revision. Historical decisions stay linked to their original rules.</p>}
      <button type="button" className={secondary} disabled={busy} onClick={()=>{
        setBusy(true);
        setError("");
        setPreview(undefined);
        void securityApi.preview(projectId,config).then(setPreview)
          .catch(reason=>setError(message(reason))).finally(()=>setBusy(false));
      }}>Preview impact</button>
      {preview && <section className="space-y-2 rounded-lg border border-slate-700 p-3 text-sm" role="status">
        {preview.recorded && <p>Recorded v{preview.recorded.version} · <Badge value={preview.recorded.outcome}/></p>}
        <p>Simulation · {formatDate(preview.createdAt)} · {preview.scanId.slice(0,8)} · <Badge value={preview.result.outcome}/></p>
        <p className="text-xs text-slate-400">Latest finished static scan with these rules enabled. No verdict saved.</p>
        {preview.result.checks.map((check,index)=><p key={index}><Badge value={check.outcome}/> {check.label} · {check.detail} {check.limit!==null && `(${check.actual??"—"} / ${check.limit})`}</p>)}
      </section>}
      <button className={primary} disabled={busy}>
        <Save size={16} />
        {busy ? "Working…" : `Save policy v${(current?.version ?? 0) + 1}`}
      </button>
    </form>
  );
}

export function SecurityPoliciesPage({
  projects,
  initialProject,
  revision,
  navigate,
  refresh,
}: {
  projects: Project[];
  initialProject?: string;
  revision: number;
  navigate: Navigate;
  refresh: () => void;
}) {
  const [selected, setSelected] = useState(initialProject ?? "");
  const [draft,setDraft] = useState<SecurityPolicy>();
  const [history, setHistory] = useState<PolicyHistory>();
  const [error, setError] = useState("");
  const [offset, setOffset] = useState(0);
  const project =
    projects.find((row) => row.id === selected) ??
    (!selected ? projects[0] : undefined);
  useEffect(() => {
    let disposed = false;
    setHistory(undefined);
    setError("");
    if (project)
      void securityApi
        .policies(project.id, offset)
        .then((value) => {
          if (!disposed) setHistory(value);
        })
        .catch((reason) => {
          if (!disposed) setError(message(reason));
        });
    return () => {
      disposed = true;
    };
  }, [project, revision, offset]);
  if (!project)
    return (
      <Panel>
        <EmptyState
          title="Select an authorized asset"
          description="Register an asset to configure a security policy."
          action={
            <button className={primary} onClick={() => navigate("assets")}>
              Assets <ArrowRight size={14} />
            </button>
          }
        />
      </Panel>
    );
  return (
    <div className="space-y-5">
      <Panel
        title="Project policy"
        description="Policies apply to static scans for the selected asset. Each save creates an immutable policy revision."
        action={
          <button
            className={secondary}
            onClick={() => navigate("gates", { projectId: project.id })}
          >
            Security gates <ArrowRight size={14} />
          </button>
        }
      >
        <label className="block max-w-lg text-sm">
          Asset
          <select
            className={field}
            value={project.id}
            onChange={(event) => {
              setSelected(event.target.value);
              setDraft(undefined);
              setOffset(0);
            }}
          >
            {projects.map((row) => (
              <option key={row.id} value={row.id}>
                {row.name} · {row.sourceType}
              </option>
            ))}
          </select>
        </label>
        <ErrorNotice message={error} />
        {history ? (
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Badge
              value={
                history.current
                  ? history.current.enabled
                    ? "enabled"
                    : "disabled"
                  : "not_configured"
              }
            />
            {history.current && (
              <span className="text-xs text-slate-400">
                Version {history.current.version} ·{" "}
                {formatDate(history.current.createdAt)}
              </span>
            )}
          </div>
        ) : (
          !error && <Loading />
        )}
      </Panel>
      {history && (
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(260px,1fr)]">
          <Panel
            title="Configure policy"
            description="Define a local deterministic gate for future static scans."
          >
            <div id="policy-editor" className="scroll-mt-6">
              {draft && <button className={secondary+" mb-3"} onClick={()=>setDraft(undefined)}>Reset to current revision</button>}
            <PolicyEditor
              key={`${project.id}:${history.current?.id ?? "new"}:${draft?.id ?? ""}`}
              draft={draft?.projectId===project.id ? draft : undefined}
              projectId={project.id}
              current={history.current}
              onSaved={() => {
                setDraft(undefined);
                setOffset(0);
                refresh();
              }}
            />
            </div>
          </Panel>
          <Panel
            title="Version history"
            description="Previously saved rules remain available for recorded evaluations."
          >
            {!history.versions.length ? (
              <EmptyState title="No saved policy" />
            ) : (
              <div className="space-y-2">
                {history.versions.map((policy) => (
                  <details
                    key={policy.id}
                    className="rounded-lg border border-slate-700 p-3"
                  >
                    <summary className="cursor-pointer text-sm font-medium">
                      Version {policy.version} ·{" "}
                      <Badge value={policy.enabled ? "enabled" : "disabled"} />
                    </summary>
                    <p className="mt-2 text-xs text-slate-400">
                      {formatDate(policy.createdAt)}
                      {policy.id!==history.current?.id && <button className={secondary+" ml-2"} onClick={()=>{
                        setDraft(policy);
                        document.getElementById("policy-editor")?.scrollIntoView({block:"start"});
                      }}>Load as draft</button>}
                    </p>
                    <p className="mt-2 text-xs">
                      Scope:{" "}
                      {policy.config.findingScope === "new"
                        ? "New findings"
                        : "All findings"}
                    </p>
                    <p className="mt-1 text-xs">
                      Required:{" "}
                      {policy.config.requiredScanners
                        .map((id) => scannerNames[id])
                        .join(", ") || "None"}
                    </p>
                    <p className="mt-1 text-xs">
                      Secrets:{" "}
                      {policy.config.blockSecrets ? "Block" : "Unrestricted"} ·
                      Incomplete:{" "}
                      {policy.config.blockIncomplete ? "Fail" : "Inconclusive"}
                    </p>
                    <div className="mt-2 grid grid-cols-2 gap-1 text-xs">
                      {gateSeverities.map((severity) => (
                        <span key={severity} className="capitalize">
                          {severity}:{" "}
                          {policy.config.limits[severity] ?? "Unlimited"}
                        </span>
                      ))}
                    </div>
                  </details>
                ))}
              </div>
            )}
            <Paging
              offset={offset}
              total={history.total}
              onChange={setOffset}
            />
          </Panel>
        </div>
      )}
    </div>
  );
}

function GateResultCard({
  evaluation,
  onOpenFinding,
}: {
  evaluation: GateEvaluation;
  onOpenFinding?: (scanId: string, findingId: string) => void;
}) {
  const { result, policy } = evaluation;
  const Icon =
    result.outcome === "passed"
      ? ShieldCheck
      : result.outcome === "failed"
        ? ShieldAlert
        : ShieldQuestion;
  return (
    <div className="rounded-xl border border-slate-700/80 bg-slate-950/20 p-4 space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <span
          className="app-stat-icon"
          data-tone={
            result.outcome === "passed"
              ? "mint"
              : result.outcome === "failed"
                ? "red"
                : "amber"
          }
        >
          <Icon size={20} />
        </span>
        <div className="flex-1">
          <p className="text-sm font-semibold">
            Policy v{policy.version} · {evaluation.origin}
          </p>
          <p className="text-xs text-slate-400">
            {formatDate(evaluation.evaluatedAt)} ·{" "}
            {policy.config.findingScope === "new"
              ? "New findings"
              : "All findings"}
          </p>
        </div>
        <Badge value={result.outcome} />
      </div>
      {result.baselineScanId && (
        <p className="break-all text-xs text-slate-400">
          Previous scan {result.baselineScanId.slice(0, 8)} · Comparable:{" "}
          {result.comparableScanners
            .map((id) => scannerNames[id] ?? id)
            .join(", ") || "None"}
          {result.excludedScanners.length
            ? ` · Excluded: ${result.excludedScanners
                .map((id) => scannerNames[id] ?? id)
                .join(", ")}`
            : ""}
        </p>
      )}
      <div className="divide-y divide-slate-700/70">
        {result.checks.map((check, index) => (
          <div key={`${check.code}-${index}`} className="space-y-1.5 py-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <strong className="text-sm font-medium">{check.label}</strong>
              <Badge value={check.outcome} />
            </div>
            <p className="text-xs leading-relaxed text-slate-400">
              {check.detail}
            </p>
            {check.actual !== null && (
              <p className="text-xs">
                Observed {check.actual.toLocaleString()}
                {check.limit !== null
                  ? ` / maximum ${check.limit.toLocaleString()}`
                  : ""}
              </p>
            )}
            {onOpenFinding && check.findingIds.length > 0 && (
              <details className="text-xs">
                <summary className="cursor-pointer text-teal-300">
                  Finding evidence ({check.findingIds.length}
                  {check.actual && check.actual > check.findingIds.length
                    ? "+"
                    : ""}
                  )
                </summary>
                <div className="mt-2 flex flex-wrap gap-2">
                  {check.findingIds.map((id) => (
                    <button
                      key={id}
                      className={secondary}
                      onClick={() => onOpenFinding(evaluation.scanId, id)}
                    >
                      Finding {id.slice(0, 8)}
                    </button>
                  ))}
                </div>
              </details>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export function ScanGatePanel({
  scanId,
  revision,
  onOpenFinding,
  onPolicies,
  onEvaluated,
}: {
  scanId: string;
  revision: number;
  onOpenFinding?: (scanId: string, findingId: string) => void;
  onPolicies?: (projectId: string) => void;
  onEvaluated?: () => void;
}) {
  const [gate, setGate] = useState<ScanGate>();
  const [localRevision, setLocalRevision] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false;
    setGate(undefined);
    setError("");
    void securityApi
      .gate(scanId)
      .then((value) => {
        if (!disposed) setGate(value);
      })
      .catch((reason) => {
        if (!disposed) setError(message(reason));
      });
    return () => {
      disposed = true;
    };
  }, [scanId, revision, localRevision]);
  const target = gate?.activePolicy;
  const activeVerdict = gate?.evaluations.find(entry=>entry.policy.id===target?.id);
  const bound = gate?.boundPolicy;
  const evaluate = (policyId: string) => {
    setBusy(true);
    setError("");
    void securityApi
      .evaluate(scanId, policyId)
      .then(() => {
        setLocalRevision((value) => value + 1);
        onEvaluated?.();
      })
      .catch((reason) => setError(message(reason)))
      .finally(() => setBusy(false));
  };
  const alreadyEvaluated = (id: string) =>
    gate?.evaluations.some((row) => row.policy.id === id);
  const available =
    gate && gate.state !== "pending" && gate.state !== "not_applicable";
  return (
    <Panel
      title="Security Gate"
      description="Local policy result for this recorded static scan. A pass requires complete applicable checks."
      action={gate && <span className="text-xs">Original decision · <Badge value={gate.state} /></span>}
    >
      <ErrorNotice message={error} />
      {!gate ? (
        !error && <Loading label="Loading security gate…" />
      ) : (
        <div className="space-y-3">
          {target && target.id !== bound?.id && (
            <p className="rounded border border-slate-700 p-3 text-sm">
              Current policy v{target.version} · <Badge value={activeVerdict?.result.outcome??"unevaluated"}/>
              {!activeVerdict && " · A historical pass does not cover this revision."}
            </p>
          )}
          {gate.boundPolicy && (
            <p className="text-xs text-slate-400">
              Bound policy v{gate.boundPolicy.version} ·{" "}
              {formatDate(gate.boundPolicy.createdAt)}. This scan retains the
              policy active when queued.
            </p>
          )}
          {gate.state === "not_applicable" && (
            <p className="text-sm text-slate-400">
              Static security policies are not applied to isolated lab scans.
            </p>
          )}
          {gate.state === "pending" && (
            <p className="text-sm text-slate-400">
              Evaluation becomes available after the scan reaches a terminal
              state.
            </p>
          )}
          {gate.state === "not_configured" && (
            <p className="text-sm text-slate-400">
              No enabled security policy has been evaluated for this scan.
              Configure a project policy to create a gate.
            </p>
          )}
          {gate.state === "unevaluated" && (
            <p className="text-sm text-slate-400">
              No recorded gate verdict yet. Evaluate an applicable policy
              version below.
            </p>
          )}
          {gate.primaryEvaluation && (
            <GateResultCard
              evaluation={gate.primaryEvaluation}
              onOpenFinding={onOpenFinding}
            />
          )}
          {gate.evaluations.filter(
            (row) => row.id !== gate.primaryEvaluation?.id,
          ).length > 0 && (
            <details className="space-y-3">
              <summary className="cursor-pointer text-sm text-slate-300">
                Other evaluations (
                {gate.evaluations.length - (gate.primaryEvaluation ? 1 : 0)})
              </summary>
              {gate.evaluations
                .filter((row) => row.id !== gate.primaryEvaluation?.id)
                .map((row) => (
                  <GateResultCard
                    key={row.id}
                    evaluation={row}
                    onOpenFinding={onOpenFinding}
                  />
                ))}
            </details>
          )}
          <div className="flex flex-wrap gap-2">
            {available && bound && !alreadyEvaluated(bound.id) && (
              <button
                className={primary}
                disabled={busy}
                onClick={() => evaluate(bound.id)}
              >
                Evaluate bound policy v{bound.version}
              </button>
            )}
            {available &&
              target &&
              target.id !== bound?.id &&
              !alreadyEvaluated(target.id) && (
                <button
                  className={primary}
                  disabled={busy}
                  onClick={() => evaluate(target.id)}
                >
                  <ClipboardCheck size={16} />
                  Evaluate active policy v{target.version}
                </button>
              )}
            {onPolicies && (
              <button
                className={secondary}
                onClick={() => onPolicies(gate.projectId)}
              >
                Project policies <ArrowRight size={14} />
              </button>
            )}
          </div>
        </div>
      )}
    </Panel>
  );
}

export function SecurityGatesPage({
  projects,
  scans,
  initialProject,
  initialScan,
  revision,
  navigate,
  onOpenFinding,
}: {
  projects: Project[];
  scans: Scan[];
  initialProject?: string;
  initialScan?: string;
  revision: number;
  navigate: Navigate;
  onOpenFinding: (scanId: string, findingId: string) => void;
}) {
  const [asset, setAsset] = useState(initialProject ?? "");
  const [selected, setSelected] = useState(initialScan ?? "");
  const [evaluations, setEvaluations] = useState<GateEvaluation[]>();
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState("");
  const eligible = scans.filter(
    (scan) => scan.mode === "static" && (!asset || scan.projectId === asset),
  );
  const current = eligible.find((scan) => scan.id === selected) ?? eligible[0];
  const [portfolioError,setPortfolioError]=useState(false);
  const [portfolio,setPortfolio] = useState<GateOverview>();
  const [outcome,setOutcome] = useState<GateHistoryFilter["outcome"]>();
  const [origin,setOrigin] = useState<GateHistoryFilter["origin"]>();
  const [historyRevision, setHistoryRevision] = useState(0);
  useEffect(() => {
    let disposed = false;
    setError("");
    setEvaluations(undefined);
    setTotal(0);
    void securityApi
      .history(offset,{projectId:asset || undefined,outcome,origin})
      .then((value) => {
        if (!disposed) {
          setEvaluations(value.evaluations);
          setTotal(value.total);
        }
      })
      .catch((reason) => {
        if (!disposed) setError(message(reason));
      });
    return () => {
      disposed = true;
    };
  }, [revision, historyRevision, offset, current?.id, asset, origin, outcome]);
  useEffect(()=>{
    let active=true;
    setPortfolioError(false);
    setPortfolio(undefined);
    void securityApi.overview().then(rows=>{if(active)setPortfolio(rows);})
      .catch(()=>{if(active)setPortfolioError(true);});
    return ()=>{active=false;};
  },[revision,historyRevision]);
  const assets = new Map(projects.filter(project=>project.approval!=="revoked").map(project=>[project.id,project]));
  const overview=portfolio?.filter(row=>assets.has(row.projectId));
  const passed=overview?.filter(row=>row.state==="passed").length??0;
  const failed=overview?.filter(row=>row.state==="failed").length??0;
  return (
    <div className="space-y-5">
      <Panel title="DevSecOps overview" description="Latest static scan per asset under the current policy. CI summaries are unverified and never replace local verdicts.">
        {!overview && !portfolioError ? <Loading label="Loading gate overview…"/> : !overview ? <button className={secondary} onClick={()=>setHistoryRevision(n=>n+1)}>Reload overview</button> : <>
          <div className="mb-4 grid grid-cols-3 gap-3">
            {Object.entries({"Passed":passed,"Failed":failed,"Needs review":overview.length-passed-failed}).map(([label,count])=>
              <div key={label} className="app-stat"><p className="app-kicker">{label}</p><p className="mt-2 text-2xl">{count}</p></div>)}
          </div>
          {!overview.length && <EmptyState title="Register an asset to track policy coverage" />}
          <div className="app-table-wrap max-h-96">
            <table className="app-table">
              <thead><tr><th>Asset / policy</th><th>Latest local gate</th><th>Last CI import · unverified</th><th>Actions</th></tr></thead>
              <tbody>{overview.map(row=><tr key={row.projectId}>
                <td>{assets.get(row.projectId)?.name}
                  <p className="text-xs text-slate-400">{row.policy ? "v"+row.policy.version : "No policy"}</p>
                </td>
                <td><Badge value={row.state}/>
                  {row.scan && <p className="mt-1 text-xs">{row.scan.status} · {row.scan.revision?.slice(0,10) ?? row.scan.id.slice(0,8)}</p>}
                  <p className="mt-1 text-xs">{row.scan && formatDate(row.scan.createdAt)}</p>
                  {row.state==="outdated" && <p className="text-xs text-amber-300">Re-evaluate current rules</p>}
                </td>
                <td>{row.ci ? <>
                  <Badge value={row.ci.outcome}/> v{row.ci.version}
                  <p className="text-xs">{formatDate(row.ci.importedAt)} · {row.ci.current?"Current policy":"Policy changed or disabled"}</p>
                  <p className="text-xs">{!row.scan?.revision?"Local commit unavailable":row.scan.revision===row.ci.revision?"Matching commit":"Different commit"}</p>
                </> : "No import"}</td>
                <td><div className="flex flex-wrap gap-2">
                  <button className={secondary} onClick={()=>navigate("policies",{projectId:row.projectId})}>Policy</button>
                  {row.scan && <button className={secondary} onClick={()=>{
                    setAsset(row.projectId);
                    setSelected(row.scan?.id ?? "");
                    setOffset(0);
                    document.getElementById("gate-review")?.scrollIntoView({block:"start"});
                  }}>Review</button>}
                  {assets.get(row.projectId)?.sourceType==="github" && <button className={secondary} onClick={()=>navigate("githubActions",{projectId:row.projectId})}>CI runs</button>}
                </div></td>
              </tr>)}</tbody>
            </table>
          </div>
        </>}
      </Panel>
      <div id="gate-review" className="scroll-mt-5"/>
      <Panel
        title="Evaluate recorded scan"
        description="Evaluate a configured policy against a recorded static audit. This action reads saved findings only."
        action={
          <button
            className={secondary}
            onClick={() =>
              navigate("policies", { projectId: asset || current?.projectId })
            }
          >
            Configure policy <ArrowRight size={14} />
          </button>
        }
      >
        <div className="grid gap-3 md:grid-cols-2">
          <label className="text-sm">
            Asset
            <select
              className={field}
              value={asset}
              onChange={(event) => {
                setAsset(event.target.value);
                setOffset(0);
                setSelected("");
              }}
            >
              <option value="">All authorized assets</option>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            Recorded static scan
            <select
              className={field}
              value={current?.id ?? ""}
              onChange={(event) => setSelected(event.target.value)}
            >
              <option value="">Choose scan</option>
              {eligible.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {assetName(projects, scan.projectId)} ·{" "}
                  {formatDate(scan.createdAt)} · {scan.status}
                </option>
              ))}
            </select>
          </label>
        </div>
      </Panel>
      {current ? (
        <ScanGatePanel
          key={current.id}
          scanId={current.id}
          revision={revision}
          onOpenFinding={onOpenFinding}
          onPolicies={(projectId) => navigate("policies", { projectId })}
          onEvaluated={() => setHistoryRevision((value) => value + 1)}
        />
      ) : (
        <Panel>
          <EmptyState title="No static scans recorded" />
        </Panel>
      )}
      <Panel
        title="Gate evaluation history"
        description="Recorded evaluations remain tied to their scan and exact policy revision."
        action={
          <button
            className={secondary}
            onClick={() => setHistoryRevision((value) => value + 1)}
          >
            Refresh history
          </button>
        }
      >
        <ErrorNotice message={error} />
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <button className={secondary} onClick={()=>{
            setAsset("");setSelected("");setOrigin(undefined);setOutcome(undefined);setOffset(0);
          }}>Reset filters</button>
          <label className="text-xs">Asset
            <select className={field} value={asset} onChange={event=>{setAsset(event.target.value);setSelected("");setOffset(0);}}>
              <option value="">All assets</option>
              {projects.map(project=><option key={project.id} value={project.id}>{project.name}</option>)}
            </select>
          </label>
          <label className="text-xs">Outcome
            <select className={field} value={outcome??""} onChange={event=>{setOutcome((event.target.value||undefined) as GateHistoryFilter["outcome"]);setOffset(0);}}>
              <option value="">All outcomes</option>
              <option value="passed">Passed</option><option value="failed">Failed</option><option value="inconclusive">Inconclusive</option>
            </select>
          </label>
          <label className="text-xs">Origin
            <select className={field} value={origin??""} onChange={event=>{setOrigin((event.target.value||undefined) as GateHistoryFilter["origin"]);setOffset(0);}}>
              <option value="">All origins</option><option value="manual">Manual</option><option value="automatic">Automatic</option>
            </select>
          </label>
        </div>
        {!evaluations ? (
          !error && <Loading />
        ) : !evaluations.length ? (
          <EmptyState title={asset || outcome || origin ? "No matching gate evaluations" : "No recorded gate evaluations"} />
        ) : (
          <div className="app-table-wrap">
            <table className="app-table">
              <thead>
                <tr>
                  <th>Asset / scan</th>
                  <th>Policy</th>
                  <th>Outcome</th>
                  <th>Evaluated</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {evaluations.map((row) => (
                  <tr key={row.id}>
                    <td>
                      {assetName(projects, row.projectId)}
                      <p className="mt-1 text-xs font-mono text-slate-400">
                        {row.scanId.slice(0, 8)}
                      </p>
                    </td>
                    <td>
                      v{row.policy.version} · {row.origin}
                    </td>
                    <td>
                      <Badge value={row.result.outcome} />
                      <details className="mt-2 max-w-md text-xs">
                        <summary className="cursor-pointer">Decision details</summary>
                        {row.result.checks.map((check,i)=><p key={i} className="mt-2">{check.outcome} · {check.label} · {check.detail}</p>)}
                      </details>
                    </td>
                    <td className="whitespace-nowrap text-xs">
                      {formatDate(row.evaluatedAt)}
                    </td>
                    <td>
                      <button
                        className={secondary}
                        onClick={() =>
                          navigate("scans", { scanId: row.scanId })
                        }
                      >
                        Open scan
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Paging offset={offset} total={total} onChange={setOffset} />
      </Panel>
    </div>
  );
}
function Paging({
  offset,
  total,
  onChange,
}: {
  offset: number;
  total: number;
  onChange: (offset: number) => void;
}) {
  if (total <= 50 && !offset) return null;
  return (
    <div className="mt-3 flex items-center justify-between gap-2 text-xs">
      <button
        className={secondary}
        disabled={!offset}
        onClick={() => onChange(Math.max(0, offset - 50))}
      >
        Previous
      </button>
      <span>
        {offset + 1}–{Math.min(offset + 50, total)} of {total}
      </span>
      <button
        className={secondary}
        disabled={offset + 50 >= total}
        onClick={() => onChange(offset + 50)}
      >
        Next
      </button>
    </div>
  );
}
