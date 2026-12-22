import { describe, expect, it } from "vitest";
import type { TrendMeasurement } from "@appsec/shared";
import { comparableTrendLinks, findingChange } from "./trendModel";

const measurement = (version: string): TrendMeasurement => ({
  counts: {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    unknown: 0,
  },
  coverage: [{ scannerId: "npm-audit", version, adapterRevision: 1 }],
});

describe("project security trend", () => {
  it("calculates reductions, increases and zero-baseline changes", () => {
    expect(findingChange(253, 63)).toEqual({
      delta: -190,
      percent: (190 / 253) * 100,
    });
    expect(findingChange(33, 66)).toEqual({ delta: 33, percent: 100 });
    expect(findingChange(2, 0)).toEqual({ delta: -2, percent: 100 });
    expect(findingChange(0, 0)).toEqual({ delta: 0, percent: 0 });
    expect(findingChange(0, 2)).toEqual({ delta: 2, percent: null });
  });

  it("links only matching scanner coverage across intervening attempts", () => {
    expect(
      comparableTrendLinks([
        measurement("1"),
        measurement("2"),
        null,
        measurement("1"),
        measurement("1"),
        measurement("2"),
      ]),
    ).toEqual([
      { from: 0, to: 3 },
      { from: 3, to: 4 },
      { from: 1, to: 5 },
    ]);
  });
});
