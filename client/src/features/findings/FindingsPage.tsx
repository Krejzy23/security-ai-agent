import { summarizeRun } from "./scannerReview";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  Bot,
  BookOpenCheck,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Search,
} from "lucide-react";
import type { Finding, ScanDetail } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  field,
  Panel,
  secondary,
  scannerNames,
} from "../../components/ui";

const severities = ["critical", "high", "medium", "low", "info", "unknown"];
const PAGE_SIZE = 25;

export function filterFindings(
  rows: Finding[],
  query: string,
  severity: string,
  review: string,
  category: string,
) {
  const q = query.trim().toLowerCase();
  return rows
    .filter(
      (row) =>
        (severity === "all" || row.severity === severity) &&
        (review === "all" || row.reviewStatus === review) &&
        (category === "all" || row.category === category) &&
        [
          row.title,
          row.ruleId,
          row.packageName,
          row.packageVersion,
          row.relativePath,
          row.zap?.targetUrl,
          ...(row.zap?.alertRefs ?? []),
          ...row.identifiers,
        ].some((value) => value?.toLowerCase().includes(q)),
    )
    .sort(
      (a, b) =>
        (severities.indexOf(a.severity) < 0
          ? 99
          : severities.indexOf(a.severity)) -
        (severities.indexOf(b.severity) < 0
          ? 99
          : severities.indexOf(b.severity)),
    );
}

export function FindingsPage({
  onRetest,
  findings,
  runs,
  initialFinding,
  onReview,
  onAi,
}: {
  onRetest?: () => void;
  findings: Finding[];
  runs: ScanDetail["runs"];
  initialFinding?: string;
  onReview: (id: string) => void;
  onAi: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [review, setReview] = useState("all");
  const [category, setCategory] = useState("all");
  const [scanner, setScanner] = useState("all");
  const [locationFilter, setLocationFilter] = useState("");
  const [ruleFilter, setRuleFilter] = useState("");
  const [selected, setSelected] = useState(initialFinding ?? "");
  const [page, setPage] = useState(0);
  const runsById = useMemo(
    () => new Map(runs.map((run) => [run.id, run])),
    [runs],
  );
  const reviews = useMemo(() => runs.map(run => ({
    run, overview: summarizeRun(run, findings),
  })), [runs, findings]);
  function selectRun(id: string, rule = "", pending = false) {
    setScanner(id);
    setReview(pending ? "unreviewed" : "all");
    setSeverity("all");
    setCategory("all");
    setQuery("");
    setRuleFilter(rule);
    setLocationFilter("");
    setSelected("");
    setPage(0);
  }
  const scannerRows = useMemo(() => findings.filter(finding =>
    scanner === "all" || runsById.get(finding.scannerRunId)?.scannerId === scanner
  ), [findings, scanner, runsById]);
  const rows = useMemo(
    () =>
      filterFindings(
        scannerRows.filter(row => (!ruleFilter || row.ruleId === ruleFilter) &&
          (!locationFilter || (row.packageName ?? row.relativePath) === locationFilter)),
        query,
        severity,
        review,
        category,
      ),
    [scannerRows, query, severity, review, category, ruleFilter, locationFilter],
  );
  const last = Math.max(0, Math.ceil(rows.length / PAGE_SIZE) - 1);
  const currentPage = Math.min(page, last);
  const active = findings.find((finding) => finding.id === selected);
  const detailRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (selected) detailRef.current?.scrollIntoView({ block: "center" });
  }, [selected]);
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {severities.map((value) => (
          <button
            key={value}
            className={`app-stat text-left ${
              severity === value ? "ring-1 ring-teal-400" : ""
            }`}
            onClick={() => {
              setSeverity(severity === value ? "all" : value);
              setPage(0);
            }}
          >
            <Badge value={value} />
            <p className="mt-2 text-2xl font-semibold">
              {scannerRows.filter((f) => f.severity === value).length}
            </p>
          </button>
        ))}
      </div>
      {reviews.length > 0 && (
        <Panel title="Scanner review" description="Run totals before filters. Choose a scanner or review pending findings.">
          <div className="space-y-3">
            {reviews.map(({run,overview}) => {
              const name = scannerNames[run.scannerId] ?? run.scannerId;
              const focused = scanner === run.scannerId;
              return (
                <article key={run.id} className={`rounded-xl border p-4 ${focused ? "border-teal-400" : "border-slate-700"}`}>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      <strong>{name}</strong>
                      <Badge value={run.status} />
                      <span className="text-xs text-slate-400">{run.version ?? "Version unavailable"}</span>
                    </div>
                    {!overview.diagnostic && (
                      <div className="flex flex-wrap gap-2">
                        <button className={secondary} aria-pressed={focused} onClick={() => selectRun(focused ? "all" : run.scannerId)}>
                          {focused ? "Show all scanners" : "Focus scanner"}
                        </button>
                        <button className={secondary} disabled={!overview.pending} onClick={() => selectRun(run.scannerId, "", true)}>
                          Review pending · {overview.pending}
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-300">
                    {overview.diagnostic ? <span>Diagnostics only · no vulnerability verdict</span> : <>
                      <span>Findings · {overview.total}</span>
                      <span>Confirmed · {overview.confirmed}</span>
                      {overview.files > 0 && <span>Files with findings · {overview.files}</span>}
                    </>}
                    {overview.counters.map(({label,value}) => <span key={label}>{label} · {value}</span>)}
                  </div>
                  {overview.warnings.map(warning =>
                    <p key={warning} className="mt-2 text-sm text-amber-300">{warning}</p>)}
                  {run.scannerId === "gitleaks" && <p className="mt-2 text-xs text-slate-400">Secret values are redacted. Review status records a human decision.</p>}
                  {(focused || runs.length === 1) && overview.packages.length + overview.files > 0 && (
                    <label className="mt-3 block text-xs">{name} · package or file
                      <select className={field} value={locationFilter} onChange={event => {
                        setLocationFilter(event.target.value);
                        setScanner(run.scannerId);
                        setSelected("");
                        setPage(0);
                      }}>
                        <option value="">All packages and files</option>
                        {[...new Set([...overview.packages, ...overview.paths])].map(value =>
                          <option key={value} value={value}>{value}</option>)}
                      </select>
                    </label>
                  )}
                  {overview.rules.length > 0 && (focused || runs.length === 1) && (
                    <label className="mt-3 block text-xs">{name} · rule or advisory
                      <select className={field} value={focused ? ruleFilter : ""} onChange={event => {
                        setRuleFilter(event.target.value);
                        setScanner(run.scannerId);
                        setSelected("");
                        setPage(0);
                      }}>
                        <option value="">All rules and advisories</option>
                        {overview.rules.map(([rule,count]) => <option key={rule} value={rule}>{rule} ({count})</option>)}
                      </select>
                    </label>
                  )}
                </article>
              );
            })}
          </div>
        </Panel>
      )}
      <Panel
        title="Finding inventory"
        action={<div className="flex flex-wrap gap-2">
          <button className={secondary} onClick={() => selectRun("all")}>Clear filters</button>
          {onRetest && <button className={secondary} onClick={onRetest}>Retest scan</button>}
        </div>}
        description="Filter by severity, scanner, category and human review status. Select a row to inspect it."
      >
        <div className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-[minmax(160px,1.8fr)_1fr_1fr_1fr_1fr]">
          <label className="relative">
            <Search
              className="absolute left-3 top-3 text-slate-500"
              size={16}
            />
            <input
              aria-label="Search vulnerabilities"
              className="app-field pl-9"
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(0);
              }}
              placeholder="Search file, package, rule, CVE…"
            />
          </label>
          <select
            aria-label="Filter scanner"
            className={field}
            value={scanner}
            onChange={(event) => {
              setScanner(event.target.value);
              setSelected("");
              setRuleFilter("");
              setLocationFilter("");
              setPage(0);
            }}
          >
            <option value="all">All scanners</option>
            {[...new Set(runs.map((run) => run.scannerId))].map((id) => (
              <option key={id} value={id}>
                {scannerNames[id] ?? id}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter severity"
            className={field}
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value);
              setPage(0);
            }}
          >
            <option value="all">All severities</option>
            {severities.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
          <select
            aria-label="Filter category"
            className={field}
            value={category}
            onChange={(event) => {
              setCategory(event.target.value);
              setPage(0);
            }}
          >
            <option value="all">All categories</option>
            {[...new Set(findings.map((f) => f.category))]
              .sort()
              .map((value) => (
                <option key={value}>{value}</option>
              ))}
          </select>
          <select
            aria-label="Filter review status"
            className={field}
            value={review}
            onChange={(event) => {
              setReview(event.target.value);
              setPage(0);
            }}
          >
            <option value="all">All review states</option>
            <option value="unreviewed">Unreviewed</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">False positive</option>
          </select>
        </div>
        {rows.length ? (
          <div className="app-table-wrap">
            <table className="app-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding / rule</th>
                  <th>Scanner / category</th>
                  <th>Review status</th>
                  <th>
                    <span className="sr-only">Details</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows
                  .slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE)
                  .map((finding) => (
                    <tr
                      key={finding.id}
                      className={
                        selected === finding.id ? "bg-teal-950/30" : ""
                      }
                    >
                      <td>
                        <Badge value={finding.severity} />
                      </td>
                      <td>
                        <p className="max-w-sm text-sm font-medium break-words">
                          {finding.title}
                        </p>
                        <p className="mt-1 break-all text-xs text-slate-400">
                          {finding.packageName
                            ? `${finding.packageName}@${finding.packageVersion} · `
                            : ""}
                          {finding.ruleId}
                        </p>
                        {!finding.zap && finding.relativePath && (
                          <p className="mt-1 break-all font-mono text-xs text-teal-300">
                            {finding.relativePath}{finding.line ? ":" + finding.line : ""}
                          </p>
                        )}
                        {finding.zap?.targetUrl && (
                          <p className="mt-1 break-all text-xs text-slate-400">
                            {finding.zap.targetUrl}
                          </p>
                        )}
                      </td>
                      <td className="text-xs">
                        <p>
                          {scannerNames[
                            runsById.get(finding.scannerRunId)?.scannerId ?? ""
                          ] ??
                            runsById.get(finding.scannerRunId)?.scannerId ??
                            "Unknown"}
                        </p>
                        <p className="mt-1 uppercase text-slate-400">
                          {finding.category}
                        </p>
                      </td>
                      <td>
                        <Badge value={finding.reviewStatus} />
                      </td>
                      <td>
                        <button
                          className="text-teal-300"
                          onClick={() => setSelected(finding.id)}
                          aria-label={`Open ${finding.title}`}
                        >
                          <ArrowRight size={17} />
                        </button>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title={
              findings.length
                ? "No matching findings"
                : reviews.some(row => row.overview.warnings.length)
                  ? "No recorded findings · check run warnings"
                  : reviews.length && reviews.every(row => row.overview.diagnostic)
                    ? "Diagnostic results are shown above"
                    : "No findings in this scan"
            }
            description="Adjust filters or select another scan."
          />
        )}
        <div className="mt-4 flex items-center justify-between gap-2 text-xs text-slate-400">
          <p>
            {rows.length
              ? `${currentPage * PAGE_SIZE + 1}–${Math.min(
                  rows.length,
                  (currentPage + 1) * PAGE_SIZE,
                )} of ${rows.length}`
              : "0 findings"}
          </p>
          <div className="flex items-center gap-2">
            <button
              className={secondary}
              aria-label="Previous page"
              disabled={currentPage === 0}
              onClick={() => setPage(currentPage - 1)}
            >
              <ChevronLeft size={16} />
            </button>
            <button
              className={secondary}
              aria-label="Next page"
              disabled={currentPage >= last}
              onClick={() => setPage(currentPage + 1)}
            >
              <ChevronRight size={16} />
            </button>
          </div>
        </div>
      </Panel>
      {active && (
        <div ref={detailRef}>
          <Panel
            title={active.title}
            description={active.ruleId}
            action={
              <button className={secondary} onClick={() => setSelected("")}>
                Close details
              </button>
            }
          >
            <div className="flex flex-wrap gap-2">
              <Badge value={active.severity} />
              <Badge value={active.reviewStatus} />
            </div>
            <p className="mt-4 text-sm leading-relaxed text-slate-300">
              {active.description}
            </p>
            {active.zap && (
              <div className="mt-4 space-y-3">
                <div className="grid gap-3 lg:grid-cols-2">
                  <div className="rounded-lg border border-slate-700/70 bg-slate-950/25 p-4">
                    <p className="app-kicker">Potential impact</p>
                    <p className="mt-2 text-sm leading-relaxed text-slate-300">
                      {active.zap.impact}
                    </p>
                  </div>
                  <div className="rounded-lg border border-teal-700/40 bg-teal-950/20 p-4">
                    <p className="app-kicker">Suggested remediation</p>
                    <p className="mt-2 text-sm leading-relaxed text-slate-200">
                      {active.zap.remediation}
                    </p>
                  </div>
                </div>
                <div className="rounded-lg border border-slate-700/70 p-4 text-sm">
                  <p className="app-kicker">Affected web endpoint</p>
                  <p className="mt-2 break-all font-mono text-slate-200">
                    {active.zap.targetUrl ??
                      "URL was not recorded in this historical scan"}
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    DAST finding from an HTTP observation. Source file and line
                    require separate code review.
                  </p>
                  <p className="mt-3 app-kicker">Alert references</p>
                  <p className="mt-1 text-slate-300">
                    {active.zap.alertRefs.join(", ") ||
                      "Rule-level reference only (historical scan)"}
                  </p>
                  <a
                    className="mt-3 inline-flex items-center gap-2 text-teal-300 underline underline-offset-2"
                    href={active.zap.documentationUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    ZAP rule documentation <ExternalLink size={14} />
                  </a>
                </div>
              </div>
            )}
            <div className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
              <div>
                <p className="app-kicker">Scanner provenance</p>
                <p className="mt-1">
                  {scannerNames[
                    runsById.get(active.scannerRunId)?.scannerId ?? ""
                  ] ??
                    runsById.get(active.scannerRunId)?.scannerId ??
                    "Unknown"}{" "}
                  · {runsById.get(active.scannerRunId)?.version ?? "—"}
                </p>
              </div>
              <div>
                <p className="app-kicker">Original severity / confidence</p>
                <p className="mt-1 break-all">
                  {active.originalSeverity ?? "—"} · {active.confidence ?? "—"}
                </p>
              </div>
              {!active.zap && (
                <>
                  <div>
                    <p className="app-kicker">Location</p>
                    <p className="mt-1 break-all font-mono text-xs text-slate-300">
                      {active.relativePath ?? "—"}
                      {active.line ? `:${active.line}` : ""}
                    </p>
                  </div>
                  <div>
                    <p className="app-kicker">Package</p>
                    <p className="mt-1 break-all">
                      {active.packageName
                        ? `${active.packageName}@${active.packageVersion}`
                        : "—"}
                    </p>
                  </div>
                </>
              )}
              <div>
                <p className="app-kicker">Identifiers</p>
                <p className="mt-1 break-all text-slate-300">
                  {active.identifiers.join(", ") || "None reported"}
                </p>
              </div>
              <div>
                <p className="app-kicker">Evidence</p>
                {runsById.get(active.scannerRunId)?.scannerId === "semgrep" && (
                  <p className="mt-1 text-slate-300">
                    Static pattern match. Source text and data flow were not retained.
                    Review the reported location before confirming or dismissing it.
                  </p>
                )}
                <p className="mt-1 text-slate-400">
                  {active.zap
                    ? active.zap.evidencePresent === null
                      ? "Historical scanner evidence was not retained."
                      : active.zap.evidencePresent
                        ? "Scanner-reported evidence [REDACTED]"
                        : "Scanner did not provide an evidence value."
                    : active.redactedEvidence ?? "No evidence stored"}
                </p>
                {active.zap && active.zap.evidenceHeaders.length > 0 && (
                  <p className="mt-1 break-words text-xs text-slate-300">
                    Affected headers: {active.zap.evidenceHeaders.join(", ")} ·
                    values redacted
                  </p>
                )}
              </div>
            </div>
            <div className="mt-5 flex flex-wrap gap-2">
              <button className={secondary} onClick={() => onReview(active.id)}>
                <BookOpenCheck size={16} /> Human review
              </button>
              <button className={secondary} onClick={() => onAi(active.id)}>
                <Bot size={16} />{" "}
                {active.zap ? "Propose AI fix" : "AI assessment"}
              </button>
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
