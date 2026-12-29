import { useEffect, useState } from "react";
import { CheckCircle2, Play, ShieldCheck } from "lucide-react";
import type { ScannerId, SecurityPolicy } from "@appsec/shared";
import type { Project, Scanner, ScanDetail } from "../../lib/audit";
import { auditApi, securityApi } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  field,
  Loading,
  Panel,
  primary,
  scannerDescriptions,
  scannerNames,
  secondary,
} from "../../components/ui";

export function NewScanPage({
  projects,
  scanners,
  scannerLoading,
  baseline,
  initialProject,
  initialScanner,
  initialBranch,
  onStart,
  onAddAsset,
}: {
  projects: Project[];
  scanners: Scanner[];
  scannerLoading: boolean;
  baseline?: ScanDetail;
  initialProject?: string;
  initialScanner?: ScannerId;
  initialBranch?: string;
  onStart: (id: string) => void;
  onAddAsset: () => void;
}) {
  const [projectId, setProjectId] = useState(initialProject ?? "");
  const [selected, setSelected] = useState<ScannerId[]>(
    baseline?.selectedScanners ?? [initialScanner ?? "npm-audit"],
  );
  const [branch, setBranch] = useState<string | undefined>(initialBranch);
  const [network, setNetwork] = useState(false);
  const [githubConsent, setGithubConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const project = projects.find((item) => item.id === projectId) ?? (baseline ? undefined : projects[0]);
  const [policy, setPolicy] = useState<SecurityPolicy | null>();
  const [policyError, setPolicyError] = useState("");
  const activeProjectId = project?.id;
  useEffect(() => {
    let disposed = false;
    setPolicy(undefined);
    setPolicyError("");
    if (activeProjectId)
      void securityApi
        .policies(activeProjectId)
        .then((result) => {
          if (!disposed)
            setPolicy(result.current?.enabled ? result.current : null);
        })
        .catch(() => {
          if (!disposed)
            setPolicyError("Could not load active security policy.");
        });
    return () => {
      disposed = true;
    };
  }, [activeProjectId]);
  const enabled = selected.filter((id) =>
    scanners.some((scanner) => scanner.id === id && scanner.available),
  );
  const requiredByPolicy = policy
    ? [
        ...new Set([
          ...policy.config.requiredScanners,
          ...(policy.config.blockSecrets ? ["gitleaks" as const] : []),
        ]),
      ]
    : [];
  const missingRequired = requiredByPolicy.filter(
    (id) => !enabled.includes(id),
  );
  const requiresNetwork = enabled.some((id) =>
    scanners.some((scanner) => scanner.id === id && scanner.networkRequired),
  );
  const remote = project?.sourceType === "github";
  const effectiveBranch = project?.approval === "browser" ? project.defaultBranch ?? "" : branch ?? project?.defaultBranch ?? "";
  const changedScope = !!baseline && (enabled.length !== selected.length ||
    (remote && effectiveBranch !== baseline.sourceBranch) || !baseline.selectedScanners);
  const ready =
    !changedScope &&
    (!baseline || !scannerLoading) &&
    !!project &&
    enabled.length > 0 &&
    (!requiresNetwork || network) &&
    (!remote || (githubConsent && !!effectiveBranch)) &&
    !busy;
  return (
    <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.7fr)_minmax(280px,1fr)]">
      <div className="space-y-5">
        <Panel
          title={baseline ? "Verify a fix" : "Target"}
          description={baseline ? "The original target is locked. Review the current source and authorize this run separately." : "Select a previously registered and explicitly authorized asset."}
        >
          {!project ? (
            <EmptyState
              title="No authorized assets"
              description="Register a project before starting an audit."
              action={
                <button className={primary} onClick={onAddAsset}>
                  Add asset
                </button>
              }
            />
          ) : (
            <div className="space-y-3">
              <label className="block text-sm">
                Asset
                <select
                  className={field}
                  disabled={!!baseline}
                  value={project.id}
                  onChange={(event) => {
                    setProjectId(event.target.value);
                    setBranch(undefined);
                    setGithubConsent(false);
                    setNetwork(false);
                  }}
                >
                  {projects.map((item) => (
                    <option value={item.id} key={item.id}>
                      {item.name} · {item.sourceType}
                    </option>
                  ))}
                </select>
              </label>
              <p className="break-all text-xs text-slate-400">
                {project.sourceReference}
              </p>
              {remote && (
                <label className="block text-sm">
                  Branch
                  <input
                    className={field}
                    readOnly={!!baseline || project.approval === "browser"}
                    value={effectiveBranch}
                    onChange={(event) => {
                      setBranch(event.target.value);
                      setGithubConsent(false);
                    }}
                    required
                  />
                </label>
              )}
            </div>
          )}
        </Panel>
        {baseline && (
          <Panel title="Retest scope" description="This checks the current source with the original scanner set. A changed tool version may prevent verification.">
            <div className="space-y-2 text-sm">
              {baseline.sourceError && <p className="text-amber-300">The original scan had a source error. This run can collect new evidence but cannot confirm fixes against that baseline.</p>}
              <p className="text-teal-300">
                {remote ? "The retest fetches the latest commit on this branch." : "Save local changes before running the retest."}
              </p>
              <p>Original scan · {new Date(baseline.createdAt).toLocaleString()} · {baseline.id.slice(0, 8)}</p>
              <p className="break-all font-mono text-xs text-slate-400">{baseline.sourceBranch ?? "Local working tree"} · {baseline.sourceRevision ?? "No recorded commit"}</p>
              <p className="text-xs text-slate-400">Scanner versions · Original → Installed now</p>
              {selected.map(id => {
                const before = baseline.runs.find(run => run.scannerId === id);
                const after = scanners.find(scanner => scanner.id === id);
                const compatible = before?.version && before.version === after?.version && after.available && !baseline.sourceError &&
                  before.status === "completed" && !before.summary?.exceptions;
                return (
                  <div key={id} className="flex flex-wrap justify-between gap-2 border-t border-slate-700 pt-2">
                    <span>{scannerNames[id] ?? id}</span>
                    <span className={compatible ? "text-teal-300" : "text-amber-300"}>
                      {before?.version ?? "Unknown"} → {after?.available ? after.version : "Unavailable"}
                      {before?.status !== "completed" || !!before.summary?.exceptions ? " · Incomplete baseline" : ""}
                    </span>
                  </div>
                );
              })}
              {changedScope && !scannerLoading && <ErrorNotice message="The original branch or scanner set is unavailable. Restore the original scope before retesting." />}
            </div>
          </Panel>
        )}
        <Panel
          title="Scanner selection"
          description={baseline ? "Locked to the original scan." : "Select the checks you want to run against this asset."}
          action={
            <button
              className={secondary}
              disabled={scannerLoading || !!baseline}
              onClick={() => {
                setSelected(
                  scanners
                    .filter((scanner) => scanner.available)
                    .map((scanner) => scanner.id),
                );
                setNetwork(false);
              }}
            >
              Select all available
            </button>
          }
        >
          {scannerLoading && !scanners.length ? (
            <Loading label="Discovering scanners…" />
          ) : !scanners.length ? (
            <EmptyState
              title="Scanner availability unknown"
              description="Refresh the workspace to retry."
            />
          ) : (
            <div className="space-y-2">
              {scanners.filter(scanner => !baseline || selected.includes(scanner.id)).map((scanner) => {
                const checked = selected.includes(scanner.id);
                return (
                  <label
                    key={scanner.id}
                    className={`flex items-start gap-3 rounded-lg border p-3 ${
                      checked
                        ? "border-teal-400/50 bg-teal-400/5"
                        : "border-slate-700"
                    } ${scanner.available ? "cursor-pointer" : "opacity-55"}`}
                  >
                    <input
                      className="mt-1"
                      type="checkbox"
                      checked={checked}
                      disabled={!!baseline || !scanner.available}
                      onChange={(event) => {
                        setSelected((previous) =>
                          event.target.checked
                            ? [...previous, scanner.id]
                            : previous.filter((id) => id !== scanner.id),
                        );
                        setNetwork(false);
                      }}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="flex flex-wrap items-center gap-2">
                        <strong className="text-sm">
                          {scannerNames[scanner.id] ?? scanner.id}
                        </strong>
                        <span className="text-xs text-slate-400">
                          {scanner.version ?? "—"}
                        </span>
                      </span>
                      <span className="mt-1 block text-xs text-slate-400">
                        {scanner.reason ?? scannerDescriptions[scanner.id]}
                      </span>
                    </span>
                    <Badge
                      value={scanner.available ? "available" : "unavailable"}
                    />
                  </label>
                );
              })}
            </div>
          )}
        </Panel>
      </div>
      <Panel
        title={baseline ? "Confirm retest" : "Review & launch"}
        description="Every audit stays within the selected source scope."
        className="xl:sticky xl:top-24"
      >
        <div className="space-y-3 border-b border-slate-700 pb-4 text-sm">
          <div className="flex justify-between gap-3">
            <span className="text-slate-400">Target</span>
            <strong className="text-right">
              {project?.name ?? "Not selected"}
            </strong>
          </div>
          <div className="flex justify-between gap-3">
            <span className="text-slate-400">Scanners selected</span>
            <strong>{enabled.length}</strong>
          </div>
          <div className="flex justify-between gap-3">
            <span className="text-slate-400">Mode</span>
            <strong>Read-only static</strong>
          </div>
        </div>
        <div className="mt-4 space-y-4 text-sm">
          <div className="flex items-start gap-2 rounded-lg border border-teal-900/60 bg-teal-950/25 p-3 text-xs leading-relaxed text-teal-200">
            <ShieldCheck size={18} className="shrink-0" /> Only approved sources
            are scanned. No target code is executed.
          </div>
          {policyError && (
            <p className="text-xs text-amber-300">{policyError}</p>
          )}
          {policy && (
            <div className="space-y-2 rounded-lg border border-slate-700 p-3">
              <div className="flex items-center justify-between gap-2">
                <strong className="text-sm">
                  Security policy v{policy.version}
                </strong>
                <Badge value="enabled" />
              </div>
              <p className="text-xs text-slate-400">
                {policy.config.findingScope === "new"
                  ? "New findings"
                  : "All findings"}{" "}
                ·{" "}
                {requiredByPolicy.length
                  ? `Required: ${requiredByPolicy
                      .map((id) => scannerNames[id])
                      .join(", ")}`
                  : "No required scanners"}
              </p>
              {missingRequired.length > 0 && (
                <>
                  <p className="text-xs text-amber-300">
                    Missing required scanners:{" "}
                    {missingRequired.map((id) => scannerNames[id]).join(", ")}.
                    The scan can run, but its gate will fail.
                  </p>
                  <button
                    className={secondary}
                    disabled={
                      !!baseline ||
                      !missingRequired.some((id) =>
                        scanners.some(
                          (scanner) => scanner.id === id && scanner.available,
                        ),
                      )
                    }
                    onClick={() => {
                      setSelected((previous) => [
                        ...new Set([
                          ...previous,
                          ...missingRequired.filter((id) =>
                            scanners.some(
                              (scanner) =>
                                scanner.id === id && scanner.available,
                            ),
                          ),
                        ]),
                      ]);
                      setNetwork(false);
                    }}
                  >
                    Select available required scanners
                  </button>
                </>
              )}
            </div>
          )}
          {requiresNetwork && (
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-1"
                checked={network}
                onChange={(event) => setNetwork(event.target.checked)}
              />
              <span>
                Allow dependency names and versions to be sent to the selected
                vulnerability service (npm registry or OSV).
              </span>
            </label>
          )}
          {remote && (
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-1"
                checked={githubConsent}
                onChange={(event) => setGithubConsent(event.target.checked)}
              />
              <span>Allow an isolated GitHub fetch for this scan.</span>
            </label>
          )}
          {!requiresNetwork && !remote && (
            <p className="flex items-center gap-2 text-xs text-slate-400">
              <CheckCircle2 size={16} className="text-emerald-300" /> No
              external network consent is needed for these local scanners.
            </p>
          )}
          <ErrorNotice message={error} />
          <button
            className={`${primary} w-full`}
            disabled={!ready}
            onClick={() => {
              if (!project || !ready) return;
              setBusy(true);
              setError("");
              void auditApi
                .start(
                  project.id,
                  enabled,
                  network,
                  !!remote && githubConsent,
                  remote ? effectiveBranch : undefined,
                  false,
                  false,
                  undefined,
                  baseline?.id,
                )
                .then((result) => {
                  setNetwork(false);
                  setGithubConsent(false);
                  onStart(result.id);
                })
                .catch((reason) =>
                  setError(
                    reason instanceof Error
                      ? reason.message
                      : "Scan could not start",
                  ),
                )
                .finally(() => setBusy(false));
            }}
          >
            <Play size={16} fill="currentColor" />
            {busy ? "Starting…" : baseline ? "Run retest" : "Launch scan"}
          </button>
        </div>
      </Panel>
    </div>
  );
}
