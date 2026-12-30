import { PdfExport } from "./PdfExport";
import { useEffect, useRef, useState } from "react";
import { ArrowRight, Download, FileText } from "lucide-react";
import {
  DonutChart,
  HorizontalBars,
  severityBreakdown,
} from "../../components/charts";
import type { ReportSummary, ComparisonScanOption } from "@appsec/shared";
import { ScanComparison } from "./ScanComparison";
import { ScanGatePanel } from "../security-policies/SecurityPolicies";
import { reportApi, type Finding } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  field,
  formatDate,
  Loading,
  Panel,
  scannerNames,
  secondary,
} from "../../components/ui";

type OpenFinding = (scanId: string, findingId: string) => void;

export function ReportPanel({
  originalId,
  scanId,
  revision,
  baselineScanId,
  onCompareScans,
  onOpenFinding,
  onPolicies,
  findings = [],
}: {
  originalId?: string;
  scanId: string;
  revision: number;
  baselineScanId?: string;
  onCompareScans: (scanId: string, baselineScanId?: string) => void;
  onOpenFinding?: OpenFinding;
  onPolicies?: (projectId: string) => void;
  findings?: Finding[];
}) {
  const [summary, setSummary] = useState<ReportSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let disposed = false;
    setSummary(null);
    setError("");
    reportApi
      .summary(scanId, baselineScanId)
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
  }, [scanId, baselineScanId, revision]);
  function download(format: "json" | "markdown") {
    setBusy(true);
    setError("");
    void reportApi
      .download(scanId, format, baselineScanId)
      .catch((reason) =>
        setError(reason instanceof Error ? reason.message : "Export failed"),
      )
      .finally(() => setBusy(false));
  }
  const comparison = summary?.comparison;
  const original = summary?.retestOf ?? originalId;
  const comparisonAnchor = useRef<HTMLDivElement>(null);
  const navigated = useRef(false);
  useEffect(() => {
    if (!navigated.current && original && comparison?.previousScanId === original && (!baselineScanId || baselineScanId === original)) {
      comparisonAnchor.current?.scrollIntoView({ block: "start" });
      navigated.current = true;
    }
  }, [original, comparison, baselineScanId]);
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
            {summary && <PdfExport key={[scanId,baselineScanId,revision].join(":")} scanId={scanId}
              baseline={baselineScanId} comparable={!!summary.comparison} />}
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
            {summary.labTargetUrl && (
              <div className="rounded-lg border border-sky-800 p-3 break-all text-sm text-sky-200">
                {summary.mode === "zap-crawl"
                  ? "Remote controlled HTTPS crawl"
                  : "Remote passive HTTPS test"}{" "}
                · {summary.labTargetUrl}
                {summary.labTargetUrls && (
                  <details className="mt-2 text-xs">
                    <summary className="cursor-pointer">
                      Approved crawl scope ({summary.labTargetUrls.length}{" "}
                      pages)
                    </summary>
                    <ul className="mt-2 space-y-1">
                      {summary.labTargetUrls.map((url) => (
                        <li key={url}>{url}</li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            )}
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
                {summary.labTargetUrl ??
                  (summary.sourceType === "github"
                    ? summary.branch
                    : "Local working tree")}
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
      {findings.some((finding) => finding.zap) && (
        <Panel
          title="ZAP findings"
          description="Review each observed web security issue and open its remediation guidance."
        >
          <div className="app-table-wrap max-h-[34rem] overflow-auto">
            <table className="app-table text-sm">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Web endpoint</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {findings
                  .filter((finding) => finding.zap)
                  .map((finding) => (
                    <tr key={finding.id}>
                      <td>
                        <Badge value={finding.severity} />
                      </td>
                      <td>
                        <p className="font-medium">{finding.title}</p>
                        <p className="mt-1 text-xs text-slate-400">
                          {finding.ruleId}
                        </p>
                      </td>
                      <td className="break-all text-xs text-slate-300">
                        {finding.zap?.targetUrl ?? "Not recorded"}
                      </td>
                      <td>
                        {onOpenFinding && (
                          <button
                            className={secondary}
                            onClick={() => onOpenFinding(scanId, finding.id)}
                          >
                            Details <ArrowRight size={14} />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      <div ref={comparisonAnchor} className="scroll-mt-24">
      <Panel
        title="Scan comparison"
        description={original ? "Review the original evidence and manually confirm candidate fixes." : "Choose two finished static scans from the same project."}
      >
        {original && summary && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-teal-700/50 p-3 text-sm">
            <span>Retest of {original.slice(0, 8)} · {comparison?.previousScanId === original ? "Original baseline selected" : "Original baseline not selected or removed"}</span>
            {comparison && comparison.previousScanId !== original && <button className={secondary} onClick={() => onCompareScans(scanId, original)}>Compare with original</button>}
          </div>
        )}
        <ComparisonScanPicker
          scanId={scanId}
          baselineScanId={baselineScanId}
          revision={revision}
          onCompareScans={onCompareScans}
        />
        <div className="mt-4">
          {comparison && summary ? (
            <ScanComparison
              key={`${scanId}:${comparison.previousScanId}`}
              preselect={summary.retestOf === comparison.previousScanId}
              comparison={comparison}
              scanId={scanId}
              createdAt={summary.createdAt}
              onOpenFinding={onOpenFinding}
            />
          ) : summary ? (
            <EmptyState
              title="No earlier scan selected"
              description="Choose an earlier finished static scan or run another audit on this project."
            />
          ) : !error ? (
            <Loading label="Preparing comparison…" />
          ) : (
            <ErrorNotice message={error} />
          )}
        </div>
      </Panel>
      </div>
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

function ComparisonScanPicker({
  scanId,
  baselineScanId,
  revision,
  onCompareScans,
}: {
  scanId: string;
  baselineScanId?: string;
  revision: number;
  onCompareScans: (scanId: string, baselineScanId?: string) => void;
}) {
  const [options, setOptions] = useState<ComparisonScanOption[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    void reportApi
      .comparisonOptions(scanId)
      .then((value) => {
        if (active) setOptions(value);
      })
      .catch((reason) => {
        if (active)
          setError(
            reason instanceof Error
              ? reason.message
              : "Scan history unavailable",
          );
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [scanId, revision]);
  const currentIndex = options.findIndex((item) => item.id === scanId);
  const baselineOptions =
    currentIndex < 0 ? [] : options.slice(currentIndex + 1);
  const label = (item: ComparisonScanOption) =>
    `${formatDate(item.createdAt)} · ${item.status} · ${
      item.branch ?? "Local working tree"
    }${item.revision ? ` · ${item.revision.slice(0, 10)}` : ""}`;
  return (
    <div className="space-y-3">
      <ErrorNotice message={error} />
      <div className="grid gap-3 md:grid-cols-2">
        <label className="grid gap-1 text-sm">
          Baseline scan
          <select
            className={field}
            disabled={loading || !!error || currentIndex < 0}
            value={baselineScanId ?? ""}
            onChange={(event) =>
              onCompareScans(scanId, event.target.value || undefined)
            }
          >
            <option value="">Automatic – retest baseline or prior scan on same branch</option>
            {baselineScanId &&
              !baselineOptions.some((item) => item.id === baselineScanId) && (
                <option value={baselineScanId}>
                  Unavailable baseline – select another
                </option>
              )}
            {baselineOptions.map((item) => (
              <option key={item.id} value={item.id}>
                {label(item)}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-sm">
          Current scan
          <select
            className={field}
            disabled={loading || !!error || options.length === 0}
            value={scanId}
            onChange={(event) => {
              const nextId = event.target.value;
              const nextIndex = options.findIndex((item) => item.id === nextId);
              const baselineIndex = options.findIndex(
                (item) => item.id === baselineScanId,
              );
              onCompareScans(
                nextId,
                baselineIndex > nextIndex ? baselineScanId : undefined,
              );
            }}
          >
            {currentIndex < 0 && (
              <option value={scanId}>
                Selected report (not a static comparison)
              </option>
            )}
            {options.map((item) => (
              <option key={item.id} value={item.id}>
                {label(item)}
              </option>
            ))}
          </select>
        </label>
      </div>
      {loading && <Loading label="Loading scans for this project…" />}
      {!loading &&
        !error &&
        currentIndex >= 0 &&
        baselineOptions.length === 0 && (
          <p className="text-xs text-slate-400">
            This is the earliest saved static scan. Choose a newer scan to
            compare.
          </p>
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
