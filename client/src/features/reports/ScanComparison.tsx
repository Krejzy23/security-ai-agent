import { useEffect, useState } from "react";
import {
  ArrowDownRight,
  ArrowRight,
  CircleCheck,
  CirclePlus,
  Search,
  ShieldAlert,
} from "lucide-react";
import {
  comparisonResolutionBatchLimit,
  type ComparisonResolution,
  type ReportSummary,
} from "@appsec/shared";
import { reportApi } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  field,
  formatDate,
  primary,
  scannerNames,
  secondary,
} from "../../components/ui";

type Comparison = NonNullable<ReportSummary["comparison"]>;
type Group = "notObserved" | "unchanged" | "new" | "returning" | "inconclusive";
type OpenFinding = (scanId: string, findingId: string) => void;
const severities = ["critical", "high", "medium", "low", "info", "unknown"];
const severityOrder = new Map(severities.map((value, index) => [value, index]));
const pageSize = 25;

export function ScanComparison({
  comparison,
  preselect = false,
  scanId,
  createdAt,
  onOpenFinding,
}: {
  comparison: Comparison;
  preselect?: boolean;
  scanId: string;
  createdAt: string;
  onOpenFinding?: OpenFinding;
}) {
  const [group, setGroup] = useState<Group>(
    comparison.notObservedCount ? "notObserved" : comparison.inconclusiveFindings.length ? "inconclusive" :
    comparison.returningIds.length ? "returning" : comparison.unchangedCount ? "unchanged" : "new",
  );
  const [query, setQuery] = useState("");
  const [scanner, setScanner] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(0);
  const [resolution, setResolution] = useState<ComparisonResolution | null>(
    null,
  );
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [resolutionError, setResolutionError] = useState("");
  const [notice, setNotice] = useState("");
  const [refresh, setRefresh] = useState(0);
  const hasMissing = comparison.sameBranch && comparison.notObservedCount > 0;
  useEffect(() => {
    if (!hasMissing) return;
    let active = true;
    void reportApi
      .resolution(scanId, comparison.previousScanId)
      .then((result) => {
        if (!active) return;
        if (result.previousScanId !== comparison.previousScanId) {
          setResolutionError("The comparison has changed. Refresh the report.");
          return;
        }
        setResolution(result);
        const suggested = preselect && refresh === 0
          ? result.entries
              .filter(entry => entry.eligible && entry.status !== "accepted_risk")
              .slice(0, comparisonResolutionBatchLimit)
              .map(entry => entry.findingId)
          : [];
        setSelected(suggested);
      })
      .catch((error) => {
        if (active)
          setResolutionError(
            error instanceof Error
              ? error.message
              : "Could not load workflow status",
          );
      });
    return () => {
      active = false;
    };
  }, [scanId, comparison.previousScanId, hasMissing, refresh, preselect]);

  const previousTotal = comparison.unchangedCount + comparison.notObservedCount;
  const currentTotal = comparison.unchangedCount + comparison.newCount;
  const delta = currentTotal - previousTotal;
  const returning = new Set(comparison.returningIds);
  const observed = [...comparison.unchangedFindings, ...comparison.newFindings];
  const recurring = observed.filter(row => returning.has(row.findingId));
  const persistent = comparison.unchangedFindings.filter(row => !returning.has(row.findingId));
  const fresh = comparison.newFindings.filter(row => !returning.has(row.findingId));
  const groups = [
    {
      id: "notObserved" as const,
      label: comparison.sameBranch ? "Not detected on retest" : "Baseline only",
      detail: comparison.sameBranch ? "Review before confirming" : "Baseline only",
      count: comparison.notObservedCount,
      icon: CircleCheck,
      color: "text-emerald-300",
      active: "border-emerald-400/60 bg-emerald-500/10",
    },
    {
      id: "unchanged" as const,
      label: "Still present",
      detail: "Matching findings",
      count: persistent.length,
      icon: ShieldAlert,
      color: "text-orange-300",
      active: "border-orange-400/60 bg-orange-500/10",
    },
    {
      id: "new" as const,
      label: "New to baseline",
      detail: "Absent from the selected baseline",
      count: fresh.length,
      icon: CirclePlus,
      color: "text-sky-300",
      active: "border-sky-400/60 bg-sky-500/10",
    },
    {
      id: "returning" as const, label: "Reappeared", detail: "Returned after a comparable absence",
      count: recurring.length, icon: ShieldAlert, color: "text-rose-300", active: "border-rose-400/60 bg-rose-400/10",
    },
    {
      id: "inconclusive" as const, label: "Unverified", detail: "Baseline findings without comparable coverage",
      count: comparison.inconclusiveFindings.length, icon: Search, color: "text-amber-300", active: "border-amber-400/60 bg-amber-400/10",
    },
  ];
  const items =
    group === "notObserved"
      ? comparison.notObservedFindings
      : group === "unchanged"
        ? persistent
        : group === "returning" ? recurring
        : group === "inconclusive" ? comparison.inconclusiveFindings : fresh;
  const search = query.trim().toLowerCase();
  const filtered = items
    .filter(
      (item) =>
        (!scanner || item.scannerId === scanner) &&
        (!severity || item.severity === severity) &&
        [
          item.title,
          item.ruleId,
          item.packageName,
          item.packageVersion,
          item.relativePath,
          ...item.identifiers,
        ].some((value) => value?.toLowerCase().includes(search)),
    )
    .sort(
      (left, right) =>
        (severityOrder.get(left.severity) ?? severities.length) -
          (severityOrder.get(right.severity) ?? severities.length) ||
        left.title.localeCompare(right.title),
    );
  const lastPage = Math.max(0, Math.ceil(filtered.length / pageSize) - 1);
  const currentPage = Math.min(page, lastPage);
  const visible = filtered.slice(
    currentPage * pageSize,
    (currentPage + 1) * pageSize,
  );
  const rowScanId =
    (group === "notObserved" || group === "inconclusive") ? comparison.previousScanId : scanId;
  const currentGroup = groups.find((item) => item.id === group)!;
  const comparable = comparison.comparableScanners.length > 0;
  const showResolution = group === "notObserved" && comparison.sameBranch;
  const statusByFinding = new Map(
    resolution?.entries.map((entry) => [entry.findingId, entry]),
  );
  const eligibleFiltered = filtered
    .filter((item) => statusByFinding.get(item.findingId)?.eligible)
    .map((item) => item.findingId);
  const eligibleVisible = visible
    .filter((item) => statusByFinding.get(item.findingId)?.eligible)
    .map((item) => item.findingId);
  const pageSelected =
    eligibleVisible.length > 0 &&
    eligibleVisible.every((id) => selected.includes(id));
  const togglePage = () =>
    setSelected((previous) =>
      pageSelected
        ? previous.filter((id) => !eligibleVisible.includes(id))
        : [...new Set([...previous, ...eligibleVisible])].slice(
            0,
            comparisonResolutionBatchLimit,
          ),
    );
  function toggleRow(id: string) {
    setSelected((previous) =>
      previous.includes(id)
        ? previous.filter((value) => value !== id)
        : previous.length < comparisonResolutionBatchLimit
          ? [...previous, id]
          : previous,
    );
  }
  async function resolveSelected() {
    if (!resolution || !selected.length) return;
    const targets = selected.flatMap((findingId) => {
      const entry = statusByFinding.get(findingId);
      return entry?.eligible
        ? [{ findingId, expectedUpdatedAt: entry.updatedAt }]
        : [];
    });
    if (targets.length !== selected.length) {
      setResolutionError(
        "Selection is stale. Refresh workflow status and review again.",
      );
      return;
    }
    setBusy(true);
    setResolutionError("");
    setNotice("");
    try {
      const result = await reportApi.resolve(scanId, {
        previousScanId: comparison.previousScanId,
        targets,
      });
      setResolution(result);
      setSelected([]);
      setNotice(
        `${targets.length} finding${
          targets.length === 1 ? "" : "s"
        } marked as resolved in Vulnerabilities.`,
      );
    } catch (error) {
      setResolutionError(
        error instanceof Error ? error.message : "Could not resolve findings",
      );
      setResolution(null);
      setSelected([]);
      setRefresh((value) => value + 1);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid items-center gap-3 sm:grid-cols-[1fr_auto_1fr]">
        <div className="app-stat">
          <p className="text-xs text-slate-400">
            Previous scan · {formatDate(comparison.previousCreatedAt)}
          </p>
          <p className="mt-2 text-2xl font-semibold tabular-nums">
            {comparable ? previousTotal.toLocaleString() : "—"}
          </p>
          <p className="text-xs text-slate-400">Comparable findings</p>
        </div>
        <ArrowRight size={20} className="hidden text-slate-500 sm:block" />
        <div className="app-stat">
          <p className="text-xs text-slate-400">
            Current scan · {formatDate(createdAt)}
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            <span className="text-2xl font-semibold tabular-nums">
              {comparable ? currentTotal.toLocaleString() : "—"}
            </span>
            {comparable && (
              <span
                className={`flex items-center gap-1 text-sm font-medium ${
                  delta < 0
                    ? "text-emerald-300"
                    : delta > 0
                      ? "text-orange-300"
                      : "text-slate-400"
                }`}
              >
                {delta < 0 && <ArrowDownRight size={16} />}{" "}
                {delta > 0 ? "+" : ""}
                {delta.toLocaleString()}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400">Comparable findings</p>
        </div>
      </div>
      {!comparison.sameBranch && (
        <p
          role="status"
          className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-200"
        >
          Branches differ: {comparison.previousBranch ?? "Local working tree"} →{" "}
          {comparison.currentBranch ?? "Local working tree"}. This comparison is
          read-only. Resolution requires a retest on the same branch.
        </p>
      )}
      <p className="text-xs text-slate-400">
        Comparable scanners:{" "}
        {comparison.comparableScanners
          .map((id) => scannerNames[id] ?? id)
          .join(", ") || "None"}
        .
      </p>
      {comparison.excludedScanners.length > 0 && (
        <p
          role="status"
          className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-200"
        >
          Excluded from comparison:{" "}
          {comparison.excludedScanners
            .map((id) => scannerNames[id] ?? id)
            .join(", ")}
          . Scanner coverage or versions differ; these findings cannot be
          classified by this comparison.
        </p>
      )}
      <div className="rounded-lg border border-slate-700 p-3 text-xs">
        <p className="mb-2 break-all font-mono text-slate-300">
          {comparison.previousRevision ?? "No baseline commit"} → {comparison.currentRevision ?? "No current commit"}
        </p>
        <p className="mb-1 font-medium">
          Scanner coverage · {comparison.comparableScanners.length} of {comparison.coverage.length} comparable
        </p>
        {comparison.coverage.map(run => (
          <div key={run.scannerId} className="flex flex-wrap justify-between gap-2 py-1">
            <span>{scannerNames[run.scannerId] ?? run.scannerId} · {run.before ?? "—"} → {run.after ?? "—"}</span>
            <span className={run.reason ? "text-amber-300" : "text-teal-300"}>{run.reason ?? "Comparable"}</span>
          </div>
        ))}
      </div>
      {!comparable && !comparison.inconclusiveFindings.length ? (
        <EmptyState
          title="No comparable scanner results"
          description="Run the same compatible scanner versions with complete coverage to compare findings."
        />
      ) : (
        <>
          <div
            className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5"
            aria-label="Finding comparison groups"
          >
            {groups.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={group === item.id}
                  onClick={() => {
                    setGroup(item.id);
                    if (item.id !== group) setSelected([]);
                    setScanner("");
                    setQuery("");
                    setSeverity("");
                    setPage(0);
                  }}
                  className={`rounded-xl border p-4 text-left transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-300 ${
                    group === item.id
                      ? item.active
                      : "border-slate-700 bg-slate-900/30 hover:border-slate-500"
                  }`}
                >
                  <div
                    className={`flex items-center gap-2 text-sm font-medium ${item.color}`}
                  >
                    <Icon size={18} />
                    {item.label}
                  </div>
                  <p className="mt-2 text-2xl font-semibold tabular-nums">
                    {item.count.toLocaleString()}
                  </p>
                  <p className="text-xs text-slate-400">{item.detail}</p>
                </button>
              );
            })}
          </div>
          <p className="text-xs text-slate-400">
            {group === "inconclusive" ? "These baseline findings could not be verified. Check the scanner reasons above before repeating the scan." :
            group === "returning" ? "The same fingerprint returned after an earlier compatible check did not detect it. Review the current evidence before reopening the issue." :
            <>A finding no longer observed on a comparable scan is a potential fix
            when the branch matches. Confirm it in Vulnerabilities. npm audit
            findings with the same rule, package and dependency location remain
            matched after a version change. Other matches use scanner
            fingerprints.</>}
          </p>
          <div className="grid gap-3 md:grid-cols-[minmax(0,1.5fr)_1fr_1fr]">
            <label className="relative">
              <span className="sr-only">Search comparison findings</span>
              <Search
                size={16}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
              />
              <input
                className={`${field} pl-9`}
                placeholder="Search findings, packages, rules…"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setPage(0);
                }}
              />
            </label>
            <label>
              <span className="sr-only">Scanner</span>
              <select
                className={field}
                value={scanner}
                onChange={(event) => {
                  setScanner(event.target.value);
                  setPage(0);
                }}
              >
                <option value="">All scanners</option>
                {comparison.coverage.map(({ scannerId: id }) => (
                  <option value={id} key={id}>
                    {scannerNames[id] ?? id}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span className="sr-only">Severity</span>
              <select
                className={field}
                value={severity}
                onChange={(event) => {
                  setSeverity(event.target.value);
                  setPage(0);
                }}
              >
                <option value="">All severities</option>
                {severities.map((value) => (
                  <option value={value} key={value}>
                    {value}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="flex items-center justify-between gap-3">
            <h3 className={`text-sm font-semibold ${currentGroup.color}`}>
              {currentGroup.label}
            </h3>
            <span className="text-xs text-slate-400">
              {filtered.length.toLocaleString()} of{" "}
              {items.length.toLocaleString()} findings
            </span>
          </div>
          {showResolution && hasMissing && (
            <div className="space-y-2 rounded-lg border border-slate-700 bg-slate-900/30 p-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="text-sm">
                  <p className="font-medium text-slate-200">
                    Confirm reviewed fixes
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    {preselect && !refresh && "Review suggested fixes. Accepted risks require manual selection. "}

                    {selected.length}/{comparisonResolutionBatchLimit} selected
                    · {eligibleFiltered.length} eligible in filtered results
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    className={secondary}
                    disabled={busy || !eligibleFiltered.length}
                    onClick={() =>
                      setSelected(
                        eligibleFiltered.slice(
                          0,
                          comparisonResolutionBatchLimit,
                        ),
                      )
                    }
                  >
                    {eligibleFiltered.length > comparisonResolutionBatchLimit
                      ? `Select first ${comparisonResolutionBatchLimit} matching`
                      : "Select all eligible"}
                  </button>
                  <button
                    type="button"
                    className={secondary}
                    disabled={busy || selected.length === 0}
                    onClick={() => setSelected([])}
                  >
                    Clear selection
                  </button>
                  <button
                    type="button"
                    className={primary}
                    disabled={busy || !resolution || selected.length === 0}
                    onClick={() => {
                      const hidden = selected.filter(id => !eligibleFiltered.includes(id)).length;
                      const message = `Mark ${selected.length} findings as resolved after reviewing the evidence?`;
                      if (window.confirm(hidden ? `${message} ${hidden} selected findings are hidden by filters.` : message)) {
                        void resolveSelected();
                      }
                    }}
                  >
                    <CircleCheck size={16} />{" "}
                    {busy
                      ? "Resolving…"
                      : `Mark as resolved (${selected.length})`}
                  </button>
                </div>
              </div>
              {!resolution && !resolutionError && (
                <p className="text-xs text-slate-400" role="status">
                  Checking workflow status…
                </p>
              )}
              <ErrorNotice message={resolutionError} />
              {resolutionError && (
                <button
                  className={secondary}
                  disabled={busy}
                  onClick={() => {
                    setResolutionError("");
                    setRefresh((value) => value + 1);
                  }}
                >
                  Refresh workflow status
                </button>
              )}
              {notice && (
                <p role="status" className="text-sm text-emerald-300">
                  {notice}
                </p>
              )}
            </div>
          )}
          {visible.length === 0 ? (
            <EmptyState
              title={
                items.length
                  ? "No matching findings"
                  : "No findings in this group"
              }
            />
          ) : (
            <div className="app-table-wrap">
              <table className="app-table">
                <thead>
                  <tr>
                    {showResolution && (
                      <th>
                        <input
                          type="checkbox"
                          aria-label="Select eligible findings on this page"
                          checked={pageSelected}
                          disabled={
                            busy ||
                            !eligibleVisible.length ||
                            (!pageSelected &&
                              selected.length >= comparisonResolutionBatchLimit)
                          }
                          onChange={togglePage}
                        />
                      </th>
                    )}
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Scanner</th>
                    <th>Location / package</th>
                    {showResolution && <th>Workflow</th>}
                    {onOpenFinding && <th>Details</th>}
                  </tr>
                </thead>
                <tbody>
                  {visible.map((item) => (
                    <tr key={item.findingId}>
                      {showResolution && (
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select ${item.title} ${item.ruleId} ${
                              item.relativePath ?? ""
                            }`}
                            checked={selected.includes(item.findingId)}
                            disabled={
                              busy ||
                              !statusByFinding.get(item.findingId)?.eligible ||
                              (!selected.includes(item.findingId) &&
                                selected.length >=
                                  comparisonResolutionBatchLimit)
                            }
                            onChange={() => toggleRow(item.findingId)}
                          />
                        </td>
                      )}
                      <td>
                        <p className="break-words font-medium">{item.title}</p>
                        <p className="mt-1 break-all text-xs text-slate-400">
                          {[item.ruleId, ...item.identifiers].join(" · ")}
                        </p>
                      </td>
                      <td>
                        <Badge value={item.severity} />
                      </td>
                      <td className="text-sm">
                        {scannerNames[item.scannerId] ?? item.scannerId}
                      </td>
                      <td className="text-xs text-slate-400">
                        {item.packageName && (
                          <p className="break-all font-medium text-slate-300">
                            {item.packageName}
                            {item.packageVersion
                              ? `@${item.packageVersion}`
                              : ""}
                          </p>
                        )}
                        {"matchType" in item &&
                          item.matchType === "dependency" &&
                          "previousPackageVersion" in item &&
                          typeof item.previousPackageVersion === "string" && (
                            <p className="mt-1 break-all text-amber-300">
                              Version changed: {item.previousPackageVersion} →{" "}
                              {item.packageVersion}
                            </p>
                          )}
                        {item.relativePath && (
                          <p className="break-all font-mono">
                            {item.relativePath}
                            {item.line !== null ? `:${item.line}` : ""}
                          </p>
                        )}
                        {!item.packageName && !item.relativePath && "—"}
                      </td>
                      {showResolution && (
                        <td>
                          <ResolutionStatus
                            entry={statusByFinding.get(item.findingId)}
                          />
                        </td>
                      )}
                      {onOpenFinding && (
                        <td>
                          <div className="flex flex-wrap gap-2">
                            <button
                              className={secondary}
                              onClick={() =>
                                onOpenFinding(rowScanId, item.findingId)
                              }
                            >
                              {rowScanId === scanId ? "Current" : "Previous"}
                              <ArrowRight size={14} />
                            </button>
                            {group === "unchanged" &&
                              "previousFindingId" in item &&
                              typeof item.previousFindingId === "string" && (
                                <button
                                  className={secondary}
                                  onClick={() =>
                                    onOpenFinding(
                                      comparison.previousScanId,
                                      item.previousFindingId as string,
                                    )
                                  }
                                >
                                  Previous
                                </button>
                              )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {filtered.length > pageSize && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
              <span className="text-xs text-slate-400">
                {currentPage * pageSize + 1}–
                {Math.min((currentPage + 1) * pageSize, filtered.length)} of{" "}
                {filtered.length}
              </span>
              <div className="flex gap-2">
                <button
                  className={secondary}
                  disabled={currentPage === 0}
                  onClick={() => setPage(currentPage - 1)}
                >
                  Previous page
                </button>
                <button
                  className={secondary}
                  disabled={currentPage >= lastPage}
                  onClick={() => setPage(currentPage + 1)}
                >
                  Next page
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function ResolutionStatus({
  entry,
}: {
  entry: ComparisonResolution["entries"][number] | undefined;
}) {
  if (!entry) return <span className="text-xs text-slate-400">—</span>;
  if (!entry.status)
    return <span className="text-xs text-amber-300">Workflow unavailable</span>;
  const reason =
    entry.reason === "newer_retest"
      ? "Latest retest changed"
      : entry.reason === "still_reported"
        ? "Dependency rule still reported"
        : entry.reason === "unavailable"
          ? "Workflow unavailable"
          : null;
  return (
    <div className="space-y-1">
      <Badge value={entry.status} />
      {reason && <p className="text-xs text-amber-300">{reason}</p>}
    </div>
  );
}
