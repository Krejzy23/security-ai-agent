import { DeleteScanButton } from "./ScanViews";
import { useState } from "react";
import { Clock3, FileText, GitBranch, ShieldAlert, StopCircle } from "lucide-react";
import type { Finding, Project, ScanDetail } from "../../lib/audit";
import { auditApi } from "../../lib/audit";
import { Badge, EmptyState, ErrorNotice, formatDate, Loading, Panel, primary, secondary, scannerNames } from "../../components/ui";
import { isActive } from "../../app/useWorkspace";
import { CoverageMetrics, ReportPanel } from "../reports/ReportPanel";

export function ScanOverview({
  detail,
  projects,
  findings,
  resultsLoaded,
  revision,
  onRefresh,
  onDelete,
  onRetest,
  onVulnerabilities,
  onOpenFinding,
  onPolicies,
  baselineScanId,
  onCompareScans,
}: {
  detail: ScanDetail | null;
  projects: Project[];
  findings: Finding[];
  resultsLoaded: boolean;
  revision: number;
  onRefresh: () => void;
  onDelete: (id: string) => Promise<void>;
  onRetest: () => void;
  onVulnerabilities: () => void;
  onPolicies?: (projectId: string) => void;
  baselineScanId?: string;
  onCompareScans: (scanId: string, baselineScanId?: string) => void;
  onOpenFinding: (scanId: string, findingId: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!detail) return <Loading label="Loading scan details…" />;
  const running = isActive(detail);
  const terminal = detail.runs.filter(
    (run) => !["running", "queued"].includes(run.status),
  ).length;
  const progress = detail.runs.length
    ? Math.round((terminal / detail.runs.length) * 100)
    : 0;
  return (
    <div className="space-y-5">
      <Panel
        title={
          projects.find((project) => project.id === detail.projectId)?.name ??
          "Scan details"
        }
        description={`${scannerNames[detail.mode] ?? "Static audit"} · ${
          detail.id
        }`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <Badge value={detail.status} />
            {!running && detail.mode === "static" && (
              <button className={secondary} onClick={onRetest}>Retest scan</button>
            )}
            <DeleteScanButton
              scan={detail}
              projectName={
                projects.find((project) => project.id === detail.projectId)
                  ?.name ?? "Project"
              }
              onDelete={onDelete}
            />
          </div>
        }
      >
        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <p className="app-kicker">Created</p>
            <p className="mt-2 flex items-center gap-2 text-sm">
              <Clock3 size={15} className="text-slate-500" />
              {formatDate(detail.createdAt)}
            </p>
          </div>
          <div>
            <p className="app-kicker">Source</p>
            <p className="mt-2 flex items-center gap-2 break-all text-sm">
              <GitBranch size={15} className="shrink-0 text-slate-500" />
              {detail.labTargetUrl ?? detail.sourceBranch ?? "Local working tree"}
            </p>
            {detail.sourceRevision && (
              <p className="mt-1 break-all font-mono text-xs text-slate-400">
                {detail.sourceRevision}
              </p>
            )}
          </div>
          <div>
            <p className="app-kicker">Scanner runs</p>
            <p className="mt-2 text-sm font-medium">
              {terminal} of {detail.runs.length} finished
            </p>
          </div>
        </div>
        {detail.sourceError && (
          <div className="mt-4">
            <ErrorNotice message={detail.sourceError} />
          </div>
        )}
        {running && (
          <div className="mt-5 space-y-3">
            <div className="flex justify-between text-xs text-slate-400">
              <span>
                {detail.sourceBranch && !detail.sourceRevision
                  ? "Preparing isolated GitHub checkout"
                  : "Scan in progress"}
              </span>
              <span>{progress}% scanner runs finished</span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-slate-700">
              <div
                className="h-full rounded-full bg-teal-400 transition-all"
                style={{ width: `${progress}%` }}
              />
            </div>
            <button
              className="app-button app-button-danger"
              disabled={busy}
              onClick={() => {
                setBusy(true);
                setError("");
                void auditApi
                  .cancel(detail.id)
                  .then(onRefresh)
                  .catch((reason) =>
                    setError(
                      reason instanceof Error
                        ? reason.message
                        : "Cancellation failed",
                    ),
                  )
                  .finally(() => setBusy(false));
              }}
            >
              <StopCircle size={16} /> Cancel scan
            </button>
          </div>
        )}
        <ErrorNotice message={error} />
      </Panel>
      <Panel
        title="Scanner runs"
        description="Status and findings from each selected scanner."
      >
        {detail.runs.length === 0 ? (
          <EmptyState title="No scanner runs" />
        ) : (
          <div className="app-table-wrap">
            <table className="app-table">
              <thead>
                <tr>
                  <th>Scanner</th>
                  <th>Version</th>
                  <th>Status</th>
                  <th>Reported</th>
                  <th>Coverage</th>
                </tr>
              </thead>
              <tbody>
                {detail.runs.map((run) => (
                  <tr key={run.scannerId}>
                    <td>
                      <p className="font-medium">
                        {scannerNames[run.scannerId] ?? run.scannerId}
                      </p>
                      {run.safeError && (
                        <p className="mt-1 max-w-xs text-xs text-red-300">
                          {run.safeError}
                        </p>
                      )}
                    </td>
                    <td className="font-mono text-xs text-slate-400">
                      {run.version ?? "—"}
                    </td>
                    <td>
                      <Badge value={run.status} />
                    </td>
                    <td>
                      <p>
                        {resultsLoaded && run.status === "completed"
                          ? findings.filter(
                              (finding) => finding.scannerRunId === run.id,
                            ).length
                          : "—"}
                      </p>
                    </td>
                    <td className="space-y-1 text-xs text-slate-400">
                      <CoverageMetrics
                        summary={run.summary}
                        scannerId={run.scannerId}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {!running && resultsLoaded && (
        <>
          <ReportPanel
            findings={findings}
            key={detail.id}
            scanId={detail.id}
            revision={revision}
            baselineScanId={baselineScanId}
            originalId={detail.retestOf ?? undefined}
            onCompareScans={onCompareScans}
            onOpenFinding={onOpenFinding}
            onPolicies={onPolicies}
          />
          <Panel
            title="Review findings"
            description="Open the vulnerability workspace to search, filter and review individual results."
            action={
              <button className={primary} onClick={onVulnerabilities}>
                <ShieldAlert size={16} /> View vulnerabilities
              </button>
            }
          >
            <p className="flex items-center gap-2 text-sm text-slate-400">
              <FileText size={17} /> Scanner findings are separate from human
              verdicts and AI assessments.
            </p>
          </Panel>
        </>
      )}
    </div>
  );
}
