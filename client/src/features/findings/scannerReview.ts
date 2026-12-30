import type { Finding, ScanDetail } from "../../lib/audit";

type Run = ScanDetail["runs"][number];
const metrics: Record<string, Record<string, string>> = {
  "npm-audit": { total: "Affected packages", critical: "Critical packages", high: "High packages" },
  "osv-scanner": { packageVersions: "Package versions" },
  semgrep: { reportedFiles: "Files reported", unreportedFiles: "Outside reported file list" },
  "trivy-config": { checkedFiles: "Files checked", checked: "Checks", exceptions: "Exceptions" },
  "expo-doctor": { diagnosticChecks: "Diagnostics", diagnosticPassed: "Passed", diagnosticFailed: "Failed" },
  "mobsf-static": { checked: "Checks", secure: "Secure results" },
  "mobsf-dynamic": { runtimeProcesses: "Processes", activityLaunches: "Launches", runtimeScreenshots: "Screenshots",
    observedUrls: "URLs observed", runtimeXmlFiles: "XML files", runtimeDatabaseFiles: "Database files" },
};
const web = { requests: "Requests", visitedPages: "Pages visited", approvedPages: "Approved pages", enabledRules: "Enabled rules" };

export function summarizeRun(run: Run, findings: Finding[]) {
  const rows = findings.filter(row => row.scannerRunId === run.id);
  const files = new Set<string>();
  const packages = new Set<string>();
  const rules = new Map<string, number>();
  let pending = 0;
  let confirmed = 0;
  for (const row of rows) {
    if (row.packageName) packages.add(row.packageName);
    else if (row.relativePath && !row.zap) files.add(row.relativePath);
    rules.set(row.ruleId, (rules.get(row.ruleId) ?? 0) + 1);
    if (row.reviewStatus === "unreviewed") pending++;
    if (row.reviewStatus === "confirmed") confirmed++;
  }
  const summary = run.summary;
  const labels = {
    ...metrics[run.scannerId],
    ...(run.scannerId.startsWith("zap-") ? web : {}),
    snapshotFiles: "Snapshot files", skippedEntries: "Skipped before scan", duplicates: "Duplicates removed",
  };
  const counters = Object.entries(labels).flatMap(([key, label]) => {
    const value = summary?.[key];
    return value != null && Number.isSafeInteger(value) && value >= 0 ? [{label,value}] : [];
  });
  const warnings: string[] = [];
  if (run.status !== "completed") {
    warnings.push(run.safeError || "Run incomplete. No conclusion can be drawn from missing findings.");
  } else if (!summary) {
    warnings.push("Run statistics unavailable.");
  } else {
    if (summary.exceptions) warnings.push("Partial results. Missing findings cannot verify a fix.");
    if (summary.skippedEntries) warnings.push("Some entries were excluded before scanning.");
    if (run.scannerId === "semgrep") {
      if (summary.reportedFiles == null) warnings.push("File coverage was not recorded.");
      else if (!summary.reportedFiles) warnings.push("No files reported.");
    }
    if (run.scannerId === "expo-doctor" && summary.diagnosticFailed) {
      warnings.push("Some compatibility checks failed. Review the project diagnostics separately.");
    }
    if (run.scannerId === "trivy-config" && summary.checked === 0) warnings.push("No configuration checks recorded.");
  }
  return {
    warnings, counters, pending, confirmed, total: rows.length, files: files.size,
    packages: [...packages].sort(), paths: [...files].sort(),
    diagnostic: run.scannerId === "expo-doctor" || run.scannerId === "mobsf-dynamic",
    rules: [...rules].sort(([a],[b]) => a.localeCompare(b)),
  };
}
