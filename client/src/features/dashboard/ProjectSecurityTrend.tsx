import { useEffect, useState } from "react";
import { ArrowRight, TrendingDown, TrendingUp } from "lucide-react";
import type { ProjectTrend, TrendMeasurement } from "@appsec/shared";
import { reportApi, type Project } from "../../lib/audit";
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

import { comparableTrendLinks, coverageKey, findingChange } from "./trendModel";
const coverageLabel = (measurement: TrendMeasurement) =>
  measurement.coverage
    .map(
      (run) => `${scannerNames[run.scannerId] ?? run.scannerId} ${run.version}`,
    )
    .join(", ");
const dateLabel = (date: string) =>
  new Date(date).toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
  });

function ChangeCard({
  title,
  baseline,
  current,
}: {
  title: string;
  baseline?: { createdAt: string; measurement: TrendMeasurement };
  current: number;
}) {
  const change =
    baseline && findingChange(baseline.measurement.counts.total, current);
  const delta = change?.delta;
  const color =
    delta === undefined
      ? "text-slate-400"
      : delta < 0
        ? "text-teal-300"
        : delta > 0
          ? "text-rose-300"
          : "text-slate-200";
  const percent = change?.percent;
  const percentage =
    percent == null
      ? "—"
      : `${
          change && change.delta < 0
            ? "−"
            : change && change.delta > 0
              ? "+"
              : ""
        }${percent.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
  return (
    <div className="rounded-lg border border-slate-700/70 bg-slate-950/25 p-3">
      <p className="text-xs text-slate-400">{title}</p>
      <p
        className={`mt-1 flex items-center gap-2 text-2xl font-semibold ${color}`}
      >
        {delta !== undefined && delta < 0 && <TrendingDown size={20} />}
        {delta !== undefined && delta > 0 && <TrendingUp size={20} />}
        {percentage}
      </p>
      <p className="mt-1 text-xs text-slate-300">
        {delta === undefined
          ? "No comparable scan"
          : delta < 0
            ? `${Math.abs(delta).toLocaleString()} fewer findings`
            : delta > 0
              ? `${delta.toLocaleString()} more findings`
              : "No change"}
        {percent === null && " · zero baseline"}
      </p>
      {baseline && (
        <p className="mt-1 text-xs text-slate-400">
          {formatDate(baseline.createdAt)}
        </p>
      )}
    </div>
  );
}

function TrendChart({
  trend,
  onOpenScan,
}: {
  trend: ProjectTrend;
  onOpenScan: (id: string) => void;
}) {
  const [selectedBranch, setSelectedBranch] = useState<string>();
  const [scope, setScope] = useState("all");
  const branches = [...new Set(trend.scans.map((scan) => scan.branch ?? ""))];
  const branch =
    selectedBranch !== undefined && branches.includes(selectedBranch)
      ? selectedBranch
      : branches.at(-1);
  const history = trend.scans.filter((scan) => (scan.branch ?? "") === branch);
  const scanners = [
    ...new Set(
      history.flatMap((scan) => scan.scanners.map((run) => run.scannerId)),
    ),
  ].sort();
  const activeScope = scanners.some((id) => id === scope) ? scope : "all";
  const points = history.map((scan) => ({
    ...scan,
    measurement:
      activeScope === "all"
        ? scan.all
        : scan.scanners.find((run) => run.scannerId === activeScope)
            ?.measurement ?? null,
  }));
  const valid = points.flatMap((point) =>
    point.measurement ? [{ ...point, measurement: point.measurement }] : [],
  );
  const latest = valid.at(-1);
  const links = comparableTrendLinks(points.map((point) => point.measurement));
  const linkedIndices = new Set(links.flatMap((link) => [link.from, link.to]));
  const comparableHistory = latest
    ? valid.filter(
        (point) =>
          point.scanId !== latest.scanId &&
          coverageKey(point.measurement) === coverageKey(latest.measurement),
      )
    : [];
  const first = comparableHistory[0];
  const previous = comparableHistory.at(-1);
  const step = Math.max(
    1,
    Math.ceil(
      Math.max(0, ...valid.map((point) => point.measurement.counts.total)) / 4,
    ),
  );
  const x = (index: number) =>
    points.length === 1
      ? 390
      : 54 + (index * 700) / Math.max(1, points.length - 1);
  const y = (value: number) => 204 - (value / (step * 4)) * 182;
  const series = [
    {
      label: "Total findings",
      color: "#52dcc1",
      value: (m: TrendMeasurement) => m.counts.total,
    },
    {
      label: "High / critical",
      color: "#fb7185",
      value: (m: TrendMeasurement) => m.counts.high + m.counts.critical,
    },
  ];
  if (!history.length)
    return (
      <EmptyState
        title="No historical static scans"
        description="Complete a static scan to start tracking findings over time."
      />
    );
  return (
    <>
      <div className="mb-4 grid gap-3 sm:grid-cols-2">
        {branches.length > 1 || branch ? (
          <label className="grid gap-1 text-xs text-slate-400">
            Branch
            <select
              className={field}
              value={branch}
              onChange={(event) => {
                setSelectedBranch(event.target.value);
                setScope("all");
              }}
            >
              {branches.map((value) => (
                <option key={value} value={value}>
                  {value || "Local workspace"}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <label className="grid gap-1 text-xs text-slate-400">
          Scanner coverage
          <select
            className={field}
            value={activeScope}
            onChange={(event) => setScope(event.target.value)}
          >
            <option value="all">All selected scanners</option>
            {scanners.map((id) => (
              <option key={id} value={id}>
                {scannerNames[id] ?? id}
              </option>
            ))}
          </select>
        </label>
      </div>
      {latest ? (
        <>
          <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="rounded-lg border border-slate-700/70 bg-slate-950/25 p-3">
              <p className="text-xs text-slate-400">Latest measured findings</p>
              <p className="mt-1 text-2xl font-semibold text-teal-300">
                {latest.measurement.counts.total.toLocaleString()}
              </p>
              <p className="text-xs text-slate-400">
                {formatDate(latest.createdAt)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-700/70 bg-slate-950/25 p-3">
              <p className="text-xs text-slate-400">High / critical</p>
              <p className="mt-1 text-2xl font-semibold text-rose-300">
                {latest.measurement.counts.high +
                  latest.measurement.counts.critical}
              </p>
            </div>
            <ChangeCard
              title="Change vs. first comparable scan"
              baseline={first}
              current={latest.measurement.counts.total}
            />
            <ChangeCard
              title="Change vs. previous comparable scan"
              baseline={previous}
              current={latest.measurement.counts.total}
            />
          </div>
          <div className="flex flex-wrap gap-4 text-xs text-slate-300">
            {series.map((item) => (
              <span key={item.label} className="flex items-center gap-2">
                <span
                  className="h-0.5 w-5 rounded-full"
                  style={{ backgroundColor: item.color }}
                />
                {item.label}
              </span>
            ))}
          </div>
          <svg
            className="mt-2 w-full"
            viewBox="0 0 780 266"
            role="img"
            aria-label="Reported findings by scan, connected by matching scanner coverage"
          >
            {Array.from({ length: 5 }, (_, i) => (
              <g key={i}>
                <line
                  x1="54"
                  x2="754"
                  y1={y(i * step)}
                  y2={y(i * step)}
                  stroke="#334155"
                  strokeDasharray="4 4"
                />
                <text
                  x="44"
                  y={y(i * step) + 4}
                  textAnchor="end"
                  fill="#94a3b8"
                  fontSize="12"
                >
                  {i * step}
                </text>
              </g>
            ))}
            {points.map((point, index) => (
              <g key={point.scanId}>
                {!point.measurement && (
                  <line
                    x1={x(index)}
                    x2={x(index)}
                    y1="22"
                    y2="204"
                    stroke="#64748b"
                    strokeDasharray="3 5"
                    opacity=".6"
                  />
                )}
                {(index === 0 ||
                  index === points.length - 1 ||
                  points.length <= 6 ||
                  index % Math.ceil(points.length / 5) === 0) && (
                  <text
                    x={x(index)}
                    y="230"
                    textAnchor={
                      index === 0 && points.length > 1
                        ? "start"
                        : index === points.length - 1 && points.length > 1
                          ? "end"
                          : "middle"
                    }
                    fill="#94a3b8"
                    fontSize="12"
                  >
                    {dateLabel(point.createdAt)}
                    <tspan x={x(index)} dy="15">
                      {new Date(point.createdAt).toLocaleTimeString(undefined, {
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </tspan>
                  </text>
                )}
              </g>
            ))}
            {series.map((item) => (
              <g key={item.label}>
                {links.map(({ from, to }) => {
                  const before = points[from]?.measurement;
                  const after = points[to]?.measurement;
                  if (!before || !after) return null;
                  return (
                    <line
                      key={`${from}-${to}`}
                      x1={x(from)}
                      y1={y(item.value(before))}
                      x2={x(to)}
                      y2={y(item.value(after))}
                      stroke={item.color}
                      strokeWidth="3"
                      strokeLinecap="round"
                      strokeDasharray={to - from > 1 ? "6 5" : undefined}
                    >
                      <title>
                        {item.label}: {item.value(before)} → {item.value(after)}
                      </title>
                    </line>
                  );
                })}
                {points.map((point, index) => {
                  if (!point.measurement) return null;
                  return (
                    <circle
                      key={point.scanId}
                      cx={x(index)}
                      cy={y(item.value(point.measurement))}
                      r={linkedIndices.has(index) ? 2 : 4}
                      fill={item.color}
                    >
                      <title>
                        {formatDate(point.createdAt)} · {item.label}:{" "}
                        {item.value(point.measurement)}
                      </title>
                    </circle>
                  );
                })}
              </g>
            ))}
          </svg>
          <p className="text-xs text-slate-400">
            Lines connect scans with identical scanner coverage and versions.
            Dashed segments skip intervening scans with different or incomplete
            coverage. Percentage changes measure reported finding counts; a zero
            baseline with new findings has no defined percentage.
          </p>
          {latest.scanId !== points.at(-1)?.scanId && (
            <p className="mt-2 text-xs text-amber-300">
              The latest scan has no complete measurement for this coverage.
            </p>
          )}
        </>
      ) : (
        <EmptyState
          title="No complete measurements for this coverage"
          description="Failed or incomplete scanner runs cannot establish a finding count."
        />
      )}
      <div className="mt-5 max-h-80 overflow-auto rounded-lg border border-slate-700/70">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 bg-slate-900 text-slate-400">
            <tr>
              {[
                "Scan date",
                "Status",
                "Total",
                "High / critical",
                "Coverage",
                "Report",
              ].map((label) => (
                <th key={label} className="p-3 font-medium">
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[...points].reverse().map((point) => (
              <tr key={point.scanId} className="border-t border-slate-700/60">
                <td className="whitespace-nowrap p-3 text-slate-200">
                  {formatDate(point.createdAt)}
                </td>
                <td className="p-3">
                  <Badge value={point.status} />
                </td>
                <td className="p-3 font-semibold text-teal-300">
                  {point.measurement?.counts.total ?? "—"}
                </td>
                <td className="p-3 text-rose-300">
                  {point.measurement
                    ? point.measurement.counts.high +
                      point.measurement.counts.critical
                    : "—"}
                </td>
                <td className="p-3 text-slate-400">
                  {point.measurement
                    ? coverageLabel(point.measurement)
                    : "Incomplete / unavailable"}
                </td>
                <td className="p-3">
                  <button
                    className={secondary}
                    onClick={() => onOpenScan(point.scanId)}
                  >
                    Open <ArrowRight size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function ProjectSecurityTrend({
  projects,
  initialProjectId,
  revision,
  scanRevision,
  onOpenScan,
}: {
  projects: Project[];
  initialProjectId?: string;
  revision: number;
  scanRevision: string;
  onOpenScan: (id: string) => void;
}) {
  const [selected, setSelected] = useState("");
  const projectId =
    projects.find((project) => project.id === selected)?.id ??
    projects.find((project) => project.id === initialProjectId)?.id ??
    projects[0]?.id;
  const [trend, setTrend] = useState<ProjectTrend>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!projectId) return;
    let disposed = false;
    setError("");
    void reportApi
      .trend(projectId)
      .then((result) => {
        if (!disposed) setTrend(result);
      })
      .catch((error) => {
        if (!disposed)
          setError(
            error instanceof Error ? error.message : "Trend unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [projectId, revision, scanRevision]);
  return (
    <Panel
      title="Project security trend"
      description="Historical reported findings from static scans, including high and critical severity."
      action={<TrendingDown size={20} className="text-teal-300" />}
    >
      {projects.length ? (
        <>
          <label className="mb-4 grid max-w-md gap-1 text-xs text-slate-400">
            Project
            <select
              className={field}
              value={projectId}
              onChange={(event) => setSelected(event.target.value)}
            >
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
          </label>
          {error ? (
            <ErrorNotice message={error} />
          ) : trend?.projectId === projectId && trend ? (
            <TrendChart key={projectId} trend={trend} onOpenScan={onOpenScan} />
          ) : (
            <Loading />
          )}
        </>
      ) : (
        <EmptyState title="No registered projects" />
      )}
    </Panel>
  );
}
