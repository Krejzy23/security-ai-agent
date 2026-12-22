import type { TrendMeasurement } from "@appsec/shared";

export const coverageKey = (measurement: TrendMeasurement) =>
  JSON.stringify(measurement.coverage);

export function comparableTrendLinks(
  measurements: (TrendMeasurement | null)[],
) {
  const lastByCoverage = new Map<string, number>();
  return measurements.flatMap((measurement, index) => {
    if (!measurement) return [];
    const key = coverageKey(measurement);
    const previous = lastByCoverage.get(key);
    lastByCoverage.set(key, index);
    return previous === undefined ? [] : [{ from: previous, to: index }];
  });
}

export function findingChange(previous: number, current: number) {
  const delta = current - previous;
  const percent =
    previous === 0
      ? current === 0
        ? 0
        : null
      : Math.abs((delta / previous) * 100);
  return { delta, percent };
}
