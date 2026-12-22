import { useState } from "react";
import type { Scan } from "../lib/audit";

export type ChartSlice = {
  id?: string;
  label: string;
  value: number;
  color: string;
};
const severityColors = {
  critical: "#fb7185",
  high: "#fb923c",
  medium: "#facc15",
  low: "#38bdf8",
  info: "#a3b6cd",
  unknown: "#687e98",
};
export function severityBreakdown(
  counts: Record<string, number>,
): ChartSlice[] {
  return Object.entries(severityColors).map(([label, color]) => ({
    label,
    color,
    value: counts[label] ?? 0,
  }));
}
export function severityCounts(rows: { severity: string }[]) {
  const counts: Record<string, number> = Object.create(null);
  for (const row of rows) {
    const severity = Object.hasOwn(severityColors, row.severity)
      ? row.severity
      : "unknown";
    counts[severity] = (counts[severity] ?? 0) + 1;
  }
  return counts;
}

export function ChartLegend({
  slices,
  percentages = false,
}: {
  slices: ChartSlice[];
  percentages?: boolean;
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0);
  return (
    <ul className="app-chart-legend list-none" aria-label="Chart data">
      {slices.map((slice) => (
        <li key={slice.id ?? slice.label} className="app-chart-legend-row">
          <span className="flex min-w-0 items-center gap-2 text-slate-300">
            <span
              className="app-chart-dot"
              style={{ backgroundColor: slice.color }}
            />
            <span className="capitalize">{slice.label}</span>
          </span>
          <span className="flex items-center gap-2">
            <strong className="font-semibold text-slate-100">
              {slice.value.toLocaleString()}
            </strong>
            {percentages && (
              <span className="min-w-9 text-right text-[11px] text-slate-400">
                {total && slice.value > 0 && (slice.value * 100) / total < 1
                  ? "<1%"
                  : `${total ? Math.round((slice.value * 100) / total) : 0}%`}
              </span>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function DonutChart({
  slices,
  label,
  centerLabel = "findings",
}: {
  slices: ChartSlice[];
  label: string;
  centerLabel?: string;
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0);
  let position = 0;
  const segments = slices
    .filter((slice) => slice.value > 0)
    .map((slice) => {
      const start = position;
      position += (slice.value / total) * 100;
      return `${slice.color} ${start}% ${position}%`;
    });
  return (
    <figure
      aria-label={`${label}, ${total} ${centerLabel}`}
      className="flex flex-wrap items-center justify-center gap-6 py-2 sm:flex-nowrap"
    >
      <div
        className="app-chart-donut"
        style={
          segments.length
            ? { background: `conic-gradient(${segments.join(", ")})` }
            : undefined
        }
        aria-hidden="true"
      >
        <div className="app-chart-center">
          <strong>{total.toLocaleString()}</strong>
          <span>{centerLabel}</span>
        </div>
      </div>
      <div className="min-w-32 flex-1">
        <ChartLegend slices={slices} percentages />
      </div>
    </figure>
  );
}

export function StackedChart({
  slices,
  label,
}: {
  slices: ChartSlice[];
  label: string;
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0);
  return (
    <figure aria-label={label} className="space-y-4">
      <div className="app-chart-stack" aria-hidden="true">
        {slices
          .filter((slice) => slice.value > 0)
          .map((slice) => (
            <div
              key={slice.id ?? slice.label}
              title={`${slice.label}: ${slice.value}`}
              style={{
                backgroundColor: slice.color,
                width: `${(slice.value / total) * 100}%`,
              }}
            />
          ))}
      </div>
      <ChartLegend slices={slices} percentages />
    </figure>
  );
}

export function HorizontalBars({
  slices,
  label,
}: {
  slices: ChartSlice[];
  label: string;
}) {
  const max = Math.max(1, ...slices.map((slice) => slice.value));
  return (
    <figure aria-label={label} className="space-y-3">
      {slices.map((slice) => (
        <div key={slice.id ?? slice.label} className="space-y-1.5">
          <div className="flex justify-between gap-2 text-xs">
            <span className="min-w-0 break-words text-slate-300">
              {slice.label}
            </span>
            <strong>{slice.value.toLocaleString()}</strong>
          </div>
          <div
            className="h-2 overflow-hidden rounded-full bg-slate-800"
            aria-hidden="true"
          >
            <div
              className="h-full rounded-full"
              style={{
                width: `${(slice.value / max) * 100}%`,
                backgroundColor: slice.color,
              }}
            />
          </div>
        </div>
      ))}
    </figure>
  );
}

const activityKeys = ["completed", "failed", "cancelled", "active"] as const;
const activityColors = {
  completed: "#52dcc1",
  failed: "#fb7185",
  cancelled: "#8295ac",
  active: "#60a5fa",
};
function dayKey(date: Date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(
    2,
    "0",
  )}-${String(date.getDate()).padStart(2, "0")}`;
}
function scanDays(scans: Scan[], range: number) {
  const days = new Map<
    string,
    { date: Date; counts: Record<(typeof activityKeys)[number], number> }
  >();
  for (let offset = range - 1; offset >= 0; offset--) {
    const date = new Date();
    date.setHours(12, 0, 0, 0);
    date.setDate(date.getDate() - offset);
    days.set(dayKey(date), {
      date,
      counts: { completed: 0, failed: 0, cancelled: 0, active: 0 },
    });
  }
  for (const scan of scans) {
    const day = days.get(dayKey(new Date(scan.createdAt)));
    if (!day) continue;
    const status =
      scan.status === "queued" || scan.status === "running"
        ? "active"
        : scan.status;
    day.counts[status]++;
  }
  return [...days.values()];
}

export function ScanActivityChart({ scans }: { scans: Scan[] }) {
  const [range, setRange] = useState(14);
  const days = scanDays(scans, range);
  const total = days.reduce(
    (sum, day) =>
      sum + activityKeys.reduce((daySum, key) => daySum + day.counts[key], 0),
    0,
  );
  const max = Math.max(
    1,
    ...days.map((day) =>
      activityKeys.reduce((sum, key) => sum + day.counts[key], 0),
    ),
  );
  const step = Math.max(1, Math.ceil(max / 4));
  const axisMax = step * 4;
  const ticks = [axisMax, step * 3, step * 2, step, 0];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-2">
          <strong className="text-3xl font-semibold tracking-tight">
            {total.toLocaleString()}
          </strong>
          <span className="text-xs text-slate-400">scans in period</span>
        </div>
        <div className="app-segmented" aria-label="Scan activity time range">
          {[7, 14, 30].map((days) => (
            <button
              type="button"
              key={days}
              aria-pressed={range === days}
              onClick={() => setRange(days)}
            >
              {days}D
            </button>
          ))}
        </div>
      </div>
      <figure aria-label={`Scan activity over ${range} days`}>
        <p className="mb-3 text-xs text-slate-400">
          {days[0]?.date.toLocaleDateString(undefined, {
            month: "short",
            day: "numeric",
          })}{" "}
          –{" "}
          {days.at(-1)?.date.toLocaleDateString(undefined, {
            month: "short",
            day: "numeric",
          })}
        </p>
        <div className="overflow-x-auto pt-2 pb-2">
          <div
            className="flex gap-2"
            style={{ minWidth: range === 30 ? 500 : 0 }}
          >
            <div
              className="relative h-40 w-7 shrink-0 text-right app-chart-axis"
              aria-hidden="true"
            >
              {ticks.map((tick, index) => (
                <span
                  key={tick}
                  className="absolute right-0 -translate-y-1/2"
                  style={{ top: `${index * 25}%` }}
                >
                  {tick}
                </span>
              ))}
            </div>
            <div className="min-w-0 flex-1">
              <div
                className="app-chart-grid grid h-40 items-end gap-1.5 px-1"
                style={{
                  gridTemplateColumns: `repeat(${days.length}, minmax(0,1fr))`,
                }}
              >
                {[0, 25, 50, 75].map((percent) => (
                  <div
                    key={percent}
                    className="pointer-events-none absolute inset-x-0 border-t border-slate-700/70"
                    style={{ top: `${percent}%` }}
                    aria-hidden="true"
                  />
                ))}
                {days.map((day) => {
                  const date = day.date.toLocaleDateString(undefined, {
                    month: "short",
                    day: "numeric",
                  });
                  const count = activityKeys.reduce(
                    (sum, key) => sum + day.counts[key],
                    0,
                  );
                  const description = `${date}: ${count} scans · ${activityKeys
                    .map((key) => `${key} ${day.counts[key]}`)
                    .join(", ")}`;
                  return (
                    <div
                      key={dayKey(day.date)}
                      className="relative z-10 flex h-full items-end justify-center"
                      title={description}
                      aria-label={description}
                      role="img"
                    >
                      <div
                        className="app-chart-bar"
                        style={{ height: `${(count / axisMax) * 100}%` }}
                      >
                        {activityKeys
                          .filter((key) => day.counts[key])
                          .map((key) => (
                            <div
                              key={key}
                              style={{
                                backgroundColor: activityColors[key],
                                flex: day.counts[key],
                              }}
                            />
                          ))}
                      </div>
                    </div>
                  );
                })}
              </div>
              <div
                className="mt-2 grid gap-1.5 px-1"
                style={{
                  gridTemplateColumns: `repeat(${days.length}, minmax(0,1fr))`,
                }}
                aria-hidden="true"
              >
                {days.map((day, index) => (
                  <span
                    key={dayKey(day.date)}
                    className="app-chart-axis whitespace-nowrap text-center"
                  >
                    {index === 0 ||
                    index === days.length - 1 ||
                    index % Math.ceil(range / 5) === 0
                      ? day.date.getDate()
                      : ""}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2">
          {activityKeys.map((key) => (
            <span
              key={key}
              className="flex items-center gap-1.5 text-xs capitalize text-slate-400"
            >
              <span
                className="app-chart-dot"
                style={{ backgroundColor: activityColors[key] }}
              />
              {key}{" "}
              <strong className="text-slate-200">
                {days.reduce((sum, day) => sum + day.counts[key], 0)}
              </strong>
            </span>
          ))}
        </div>
        {!total && (
          <p className="mt-3 text-xs text-slate-400">
            No recorded scans in this period.
          </p>
        )}
      </figure>
    </div>
  );
}
