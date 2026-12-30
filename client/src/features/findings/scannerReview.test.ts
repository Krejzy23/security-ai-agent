import { expect, it } from "vitest";
import type { Finding, ScanDetail } from "../../lib/audit";
import { summarizeRun } from "./scannerReview";

const run: ScanDetail["runs"][number] = {
  scannerId: "semgrep", id: "local", version: null, status: "completed", safeError: null,
  summary: {snapshotFiles: 3, reportedFiles: 2, exceptions: 1},
};

it("separates other scanner runs and counts each reported file only once", () => {
  const match = {scannerRunId: run.id, relativePath: "fixture.js", ruleId: "fixture", reviewStatus: "unreviewed"};
  const rows = [match,{...match,reviewStatus:"confirmed"},{...match,scannerRunId:"other"}] as Finding[];
  expect(summarizeRun(run,rows)).toMatchObject({
    pending:1,total:2,files:1,rules:[["fixture",2]],confirmed:1,warnings:[expect.stringContaining("Partial")],
  });
});

it("distinguishes historical data, failed checks and an empty report", () => {
  expect(summarizeRun({...run,summary:{}},[]).warnings[0]).toContain("not recorded");
  expect(summarizeRun({...run,status:"failed"},[]).warnings[0]).toContain("incomplete");
  expect(summarizeRun({...run,summary:{reportedFiles:0}},[]).warnings).toContain("No files reported.");
});

it("groups package names independently from local file evidence", () => {
  const rows = [
    {scannerRunId: run.id, packageName:"fixture", relativePath:"node_modules/fixture",ruleId:"test"},
    {scannerRunId: run.id, packageName:"fixture", relativePath:"package-lock.json",ruleId:"test"},
  ] as Finding[];
  expect(summarizeRun({...run,scannerId:"osv-scanner"},rows)).toMatchObject({
    files:0,packages:["fixture"],paths:[],total:2,
  });
});

it("does not warn just because the snapshot contains other languages", () => {
  const result = summarizeRun({...run,summary:{snapshotFiles:31,reportedFiles:12,unreportedFiles:19,exceptions:0}},[]);
  expect(result.warnings).toEqual([]);
  expect(result.counters.map(row=>row.value)).toEqual([12,19,31]);
});

it("keeps npm package counts distinct from the number of findings", () => {
  const result = summarizeRun({...run,scannerId:"npm-audit",summary:{total:1,high:0,untrusted:5}},[]);
  expect(result.total).toBe(0);
  expect(result.counters).toEqual([{label:"Affected packages",value:1},{label:"High packages",value:0}]);
});

it("separates diagnostics from finding-producing runs and hides raw metrics", () => {
  for (const scannerId of ["expo-doctor","mobsf-dynamic"]) {
    const report = summarizeRun({...run,scannerId,summary:{diagnosticFailed:1,runtimeScreenshots:2,privateValue:10}},[]);
    expect(report.diagnostic).toBe(true);
    expect(report.counters).toHaveLength(1);
    expect(report.warnings.length).toBe(scannerId==="expo-doctor"?1:0);
  }
  expect(summarizeRun({...run,scannerId:"gitleaks",summary:{skippedEntries:1}},[]).warnings).toHaveLength(1);
  expect(summarizeRun({...run,scannerId:"trivy-config"},[]).warnings[0]).toContain("Partial");
});

it("displays only recorded numeric scope metrics for web and mobile reports",()=>{
  for (const [scannerId,key] of [["zap-active","requests"],["zap-crawl","visitedPages"],
    ["zap-passive","requests"],["osv-scanner","packageVersions"],["mobsf-static","secure"]] as const) {
    const result = summarizeRun({...run,scannerId,summary:{[key]:3,arbitrary:2}},[]);
    expect(result.counters.map(row=>row.value)).toEqual([3]);
  }
});
