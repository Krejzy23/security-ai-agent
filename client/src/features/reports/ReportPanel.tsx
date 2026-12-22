import { useEffect, useState } from "react";
import { ArrowRight, Download, FileText } from "lucide-react";
import {
  DonutChart,
  HorizontalBars,
  severityBreakdown,
} from "../../components/charts";
import type { ReportSummary } from "@appsec/shared";
import { ScanGatePanel } from "../security-policies/SecurityPolicies";
import { reportApi } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  formatDate,
  Loading,
  Panel,
  scannerNames,
  secondary,
} from "../../components/ui";

type OpenFinding = (scanId: string, findingId: string) => void;

export function ReportPanel({
  scanId,
  revision,
  onOpenFinding,
  onPolicies,
}: {
  scanId: string;
  revision: number;
  onOpenFinding?: OpenFinding;
  onPolicies?: (projectId: string) => void;
}) {
  const [summary, setSummary] = useState<ReportSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false;
    setSummary(null);
    setError("");
    reportApi
      .summary(scanId)
      .then((value) => {
        if (!disposed) setSummary(value);
      })
      .catch((reason) => {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "Report unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [scanId, revision]);
  function download(format: "json" | "markdown") {
    setBusy(true);
    setError("");
    void reportApi
      .download(scanId, format)
      .catch((reason) =>
        setError(reason instanceof Error ? reason.message : "Export failed"),
      )
      .finally(() => setBusy(false));
  }
  const comparison = summary?.comparison;
  return (
    <div className="space-y-5">
      <Panel
        title="Scan report"
        description={
          summary
            ? `${summary.projectName} · ${
                scannerNames[summary.mode] ?? "Static audit"
              } · ${formatDate(summary.createdAt)}`
            : "Summary of saved scanner results and review decisions."
        }
        action={
          <div className="flex flex-wrap gap-2">
            <button
              className={secondary}
              disabled={!summary || busy}
              onClick={() => download("markdown")}
            >
              <Download size={15} /> Markdown
            </button>
            <button
              className={secondary}
              disabled={!summary || busy}
              onClick={() => download("json")}
            >
              <Download size={15} /> JSON
            </button>
          </div>
        }
      >
        <ErrorNotice message={error} />
        {!summary && !error && <Loading label="Preparing scan report…" />}
        {summary && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge value={summary.status} />
              <span
                className={
                  summary.complete
                    ? "text-emerald-300 text-xs"
                    : "text-amber-300 text-xs"
                }
              >
                {summary.complete
                  ? "All selected scanner runs and checks completed"
                  : "Partial coverage — some runs or checks did not complete"}
              </span>
            </div>
            <ErrorNotice message={summary.sourceError ?? undefined} />
            {summary.mode === "mobsf-dynamic" && (
              <p className="rounded-lg border border-sky-800 p-3 text-sm text-sky-200">
                Runtime execution and data collection are recorded in scanner
                coverage. The restricted test reports observations for human
                review.
              </p>
            )}
            {summary.mode === "expo-doctor" && (
              <p className="rounded-lg border border-sky-800 p-3 text-sm text-sky-200">
                Expo Doctor checks a sanitized manifest snapshot. Diagnostic
                failures are listed in scanner coverage and do not count as
                vulnerabilities.
              </p>
            )}
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="app-stat">
                <p className="app-kicker">Reported findings</p>
                <p className="mt-2 text-3xl font-semibold">
                  {summary.counts.total}
                </p>
              </div>
              <div className="app-stat">
                <p className="app-kicker">Human confirmed</p>
                <p className="mt-2 text-3xl font-semibold">
                  {summary.counts.review.confirmed ?? 0}
                </p>
              </div>
              <div className="app-stat">
                <p className="app-kicker">False positives</p>
                <p className="mt-2 text-3xl font-semibold">
                  {summary.counts.review.false_positive ?? 0}
                </p>
              </div>
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-700/70 bg-slate-950/25 p-4">
                <h3 className="mb-3 text-sm font-semibold">
                  Severity distribution
                </h3>
                <DonutChart
                  label="Scan severity distribution"
                  slices={severityBreakdown(summary.counts.severity)}
                  centerLabel="reported"
                />
              </div>
              <div className="rounded-xl border border-slate-700/70 bg-slate-950/25 p-4">
                <h3 className="mb-3 text-sm font-semibold">
                  Findings by category
                </h3>
                {Object.keys(summary.counts.category).length ? (
                  <HorizontalBars
                    label="Scan findings by category"
                    slices={Object.entries(summary.counts.category)
                      .sort((a, b) => b[1] - a[1])
                      .map(([category, value]) => ({
                        label: category.toUpperCase(),
                        value,
                        color: "#52dcc1",
                      }))}
                  />
                ) : (
                  <p className="py-4 text-xs text-slate-400">
                    No reported categories.
                  </p>
                )}
              </div>
            </div>
            <div className="border-t border-slate-700 pt-4 text-xs text-slate-400">
              <p>
                Source:{" "}
                {summary.sourceType === "github"
                  ? summary.branch
                  : "Local working tree"}
              </p>
              {summary.revision && (
                <p className="mt-1 break-all font-mono">
                  Commit: {summary.revision}
                </p>
              )}
            </div>
          </div>
        )}
      </Panel>
      {summary && (
        <ScanGatePanel
          scanId={scanId}
          revision={revision}
          onOpenFinding={onOpenFinding}
          onPolicies={onPolicies}
        />
      )}
      {summary && (
        <>
          <Panel
            title="Scanner coverage"
            description="Recorded per-tool outcomes and available coverage metrics."
          >
            {!summary.scannerRuns.length ? (
              <EmptyState title="No scanner runs recorded" />
            ) : (
              <div className="app-table-wrap">
                <table className="app-table">
                  <thead>
                    <tr>
                      <th>Scanner</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Coverage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.scannerRuns.map((run) => (
                      <tr key={run.id}>
                        <td>
                          <p className="font-medium">
                            {scannerNames[run.scannerId] ?? run.scannerId}
                          </p>
                          <p className="text-xs text-slate-400">
                            {run.version ?? "—"}
                          </p>
                          {run.safeError && (
                            <p className="mt-1 text-xs text-red-300">
                              {run.safeError}
                            </p>
                          )}
                        </td>
                        <td>
                          <Badge value={run.status} />
                        </td>
                        <td>{run.findingCount ?? "—"}</td>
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
          <Panel
            title="Previous scan comparison"
            description="Matching scanner versions and adapter scopes on the same asset and branch."
          >
            {comparison ? (
              <>
                <p className="mb-3 text-xs text-slate-400">
                  Previous scan · {formatDate(comparison.previousCreatedAt)}
                </p>
                <div className="grid grid-cols-3 gap-3">
                  {[
                    ["New", comparison.newCount],
                    ["Unchanged", comparison.unchangedCount],
                    ["Not observed", comparison.notObservedCount],
                  ].map(([label, count]) => (
                    <div key={label} className="app-stat">
                      <p className="text-xs text-slate-400">{label}</p>
                      <p className="mt-2 text-2xl font-semibold">{count}</p>
                    </div>
                  ))}
                </div>
                <p className="mt-4 text-xs text-slate-400">
                  Comparable:{" "}
                  {comparison.comparableScanners
                    .map((id) => scannerNames[id] ?? id)
                    .join(", ") || "None"}
                  . Excluded:{" "}
                  {comparison.excludedScanners
                    .map((id) => scannerNames[id] ?? id)
                    .join(", ") || "None"}
                  .
                </p>
                <div className="mt-4 space-y-3">
                  <ChangeList
                    title="New findings"
                    items={comparison.newFindings}
                    scanId={scanId}
                    onOpen={onOpenFinding}
                  />
                  <ChangeList
                    title="Findings no longer observed"
                    items={comparison.notObservedFindings}
                    scanId={comparison.previousScanId}
                    onOpen={onOpenFinding}
                  />
                </div>
              </>
            ) : (
              <EmptyState
                title="No previous comparable scan"
                description="Run another audit on this asset and branch to compare saved findings."
              />
            )}
          </Panel>
          <Panel
            title="AI assessment activity"
            description="Advisory records and measured usage for this audit."
          >
            {summary.aiAssessments.length ? (
              <div className="app-table-wrap">
                <table className="app-table">
                  <thead>
                    <tr>
                      <th>Provider / model</th>
                      <th>Status</th>
                      <th>Suggested priority</th>
                      <th>Tokens in / out</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.aiAssessments.map((item) => (
                      <tr key={item.id}>
                        <td>
                          {item.provider}
                          <p className="text-xs text-slate-400">{item.model}</p>
                        </td>
                        <td>
                          <Badge value={item.status} />
                        </td>
                        <td>{item.suggestedPriority ?? "—"}</td>
                        <td>
                          {item.inputTokens ?? "—"} / {item.outputTokens ?? "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-sm text-slate-400">
                No AI assessments recorded.
              </p>
            )}
          </Panel>
          <Panel title="Report limitations">
            <ul className="space-y-2 text-xs leading-relaxed text-slate-400">
              {summary.limitations.map((value) => (
                <li key={value} className="flex gap-2">
                  <FileText size={14} className="shrink-0" />
                  {value}
                </li>
              ))}
            </ul>
          </Panel>
        </>
      )}
    </div>
  );
}

export function CoverageMetrics({
  summary,
  scannerId,
}: {
  summary: Record<string, number> | null;
  scannerId: string;
}) {
  if (!summary) return <span>—</span>;
  const metrics = [
    ["requests", "HTTP requests"],
    ["enabledRules", "enabled passive rules"],
    ["approvedPages", "approved pages"],
    ["visitedPages", "visited pages"],
    ["activeRules", "enabled active rules"],
    ["activeRequests", "active requests"],
    ["diagnosticChecks", "diagnostic checks"],
    ["diagnosticPassed", "diagnostics passed"],
    ["diagnosticFailed", "diagnostics failed"],
    ["secure", "secure observations"],
    ["runtimeProcesses", "observed app processes"],
    ["activityLaunches", "approved activity launches"],
    ["runtimeScreenshots", "report-indexed screenshots"],
    ["observedUrls", "observed URL references"],
    ["runtimeXmlFiles", "runtime XML files"],
    ["runtimeDatabaseFiles", "runtime database files"],
    ["packageVersions", "package versions"],
    [
      "checked",
      scannerId === "mobsf-static"
        ? "scorecard observations"
        : "configuration checks",
    ],
    ["checkedFiles", "checked files"],
    ["snapshotFiles", "snapshot files"],
    ["skippedEntries", "excluded entries"],
    ["duplicates", "deduplicated"],
  ] as const;
  const present = metrics.filter(([key]) => summary[key] !== undefined);
  const affectedPackages =
    scannerId === "npm-audit" ? summary.total : undefined;
  return (
    <>
      {affectedPackages !== undefined && (
        <p>{affectedPackages} affected packages</p>
      )}
      {present.map(([key, label]) => (
        <p key={key}>
          {summary[key]} {label}
        </p>
      ))}
      {(summary.exceptions ?? 0) > 0 && (
        <p className="text-amber-300">{summary.exceptions} check exceptions</p>
      )}
      {!present.length &&
        affectedPackages === undefined &&
        !summary.exceptions && <span>—</span>}
    </>
  );
}

function ChangeList({
  title,
  items,
  scanId,
  onOpen,
}: {
  title: string;
  items: NonNullable<ReportSummary["comparison"]>["newFindings"];
  scanId: string;
  onOpen?: OpenFinding;
}) {
  return (
    <details className="rounded-lg border border-slate-700 p-3">
      <summary className="cursor-pointer text-sm font-medium">
        {title} ({items.length})
      </summary>
      {items.length > 0 ? (
        <ul className="mt-3 max-h-80 divide-y divide-slate-700 overflow-y-auto">
          {items.map((item) => (
            <li
              key={item.findingId}
              className="flex items-center justify-between gap-3 py-2 text-sm"
            >
              <div className="min-w-0">
                <span className="break-words">{item.title}</span>
                <p className="text-xs text-slate-400">
                  {scannerNames[item.scannerId] ?? item.scannerId}
                </p>
              </div>
              {onOpen && (
                <button
                  className="text-teal-300"
                  aria-label={`Open ${item.title}`}
                  onClick={() => onOpen(scanId, item.findingId)}
                >
                  <ArrowRight size={16} />
                </button>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-xs text-slate-400">
          No findings in this group.
        </p>
      )}
    </details>
  );
}
