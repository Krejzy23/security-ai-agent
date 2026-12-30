import { auditApi } from "../../lib/audit";
import { isLabScanner, scannerIdSchema } from "@appsec/shared";
import type { HealthResponse } from "@appsec/shared";
import type { Page, Route, RouteParams } from "../../app/navigation";
import { isActive, type Workspace } from "../../app/useWorkspace";
import {
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  primary,
  secondary,
} from "../../components/ui";
import { Dashboard } from "../dashboard/Dashboard";
import { lazy } from "react";
import { HistoryTable, ScanPicker } from "../scans/ScanViews";

const ScanOverview = lazy(() => import("../scans/ScanOverview").then(module => ({ default: module.ScanOverview })));
const AssetsPage = lazy(() => import("../assets/AssetsPage").then(module => ({ default: module.AssetsPage })));
const TestingLab = lazy(() => import("../lab/TestingLab").then(module => ({ default: module.TestingLab })));
const NewScanPage = lazy(() => import("../scans/NewScanPage").then(module => ({ default: module.NewScanPage })));
const FindingsPage = lazy(() => import("../findings/FindingsPage").then(module => ({ default: module.FindingsPage })));
const VulnerabilityManagement = lazy(() => import("../vulnerabilities/VulnerabilityViews").then(module => ({ default: module.VulnerabilityManagement })));
const CveMonitoring = lazy(() => import("../vulnerabilities/VulnerabilityViews").then(module => ({ default: module.CveMonitoring })));
const SecurityPoliciesPage = lazy(() => import("../security-policies/SecurityPolicies").then(module => ({ default: module.SecurityPoliciesPage })));
const SecurityGatesPage = lazy(() => import("../security-policies/SecurityPolicies").then(module => ({ default: module.SecurityGatesPage })));
const GitHubActionsPage = lazy(() => import("../github-actions/GitHubActionsPage").then(module => ({ default: module.GitHubActionsPage })));
const ReportPanel = lazy(() => import("../reports/ReportPanel").then(module => ({ default: module.ReportPanel })));
const AiPanel = lazy(() => import("../ai/AiPanel").then(module => ({ default: module.AiPanel })));
const MemoryPanel = lazy(() => import("../memory/MemoryPanel").then(module => ({ default: module.MemoryPanel })));
const ConfigurationsPage = lazy(() => import("../settings/SettingsViews").then(module => ({ default: module.ConfigurationsPage })));
const DiscoveryPage = lazy(() => import("../settings/SettingsViews").then(module => ({ default: module.DiscoveryPage })));
const SettingsPage = lazy(() => import("../settings/SettingsViews").then(module => ({ default: module.SettingsPage })));

export function AuditWorkspace({
  route,
  workspace,
  navigate,
  refresh,
  revision,
  health,
  failed,
}: {
  route: Route;
  workspace: Workspace;
  navigate: (page: Page, params?: RouteParams) => void;
  refresh: () => void;
  revision: number;
  health: HealthResponse["data"] | null;
  failed: boolean;
}) {
  const { page, findingId } = route;
  const {
    projects,
    scans,
    scanners,
    detail,
    selected,
    findings,
    resultsLoaded,
  } = workspace;
  const scanParams = { scanId: selected };
  const removeScan = async (id: string) => {
    await auditApi.remove(id);
    workspace.forgetScan(id);
    if (page === "scans" || route.scanId === id) navigate("history");
    refresh();
  };
  const openFinding = (scanId: string, findingId: string) =>
    navigate("vulnerabilities", { scanId, findingId });
  const approvedProjects = projects.filter(project => project.approval !== "revoked");
  if ((page === "newScan" || page === "lab") && projects.some(project =>
    project.id === route.projectId && project.approval === "revoked")) {
    return <ErrorNotice message="This asset is inactive. Review its access in Assets." />;
  }
  switch (page) {
    case "dashboard":
      return (
        <Dashboard
          workspace={workspace}
          navigate={navigate}
          revision={revision}
        />
      );
    case "assets":
      return (
        <AssetsPage
          onOpen={openFinding}
          onPlan={(projectId) => navigate("management", {projectId})}
          projects={projects}
          onRegistered={refresh}
          onScan={(projectId) => navigate("newScan", { projectId })}
        />
      );
    case "discovery":
      return <DiscoveryPage workspace={workspace} onRefresh={refresh} />;
    case "newScan": {
      const original = route.baselineScanId;
      if (original && route.scanId !== original) return <ErrorNotice message="Reopen the original scan to prepare a retest." />;
      if (original && workspace.loading) return <Loading label="Loading authorized assets…" />;
      if (original && (!detail || detail.id !== original))
        return workspace.detailError ? <ErrorNotice message={workspace.detailError} /> : <Loading label="Loading original scan…" />;
      if (original && detail && (detail.mode !== "static" || !["completed", "failed", "cancelled"].includes(detail.status) ||
        !approvedProjects.some(project => project.id === detail.projectId))) {
        return <ErrorNotice message="Retests require a finished static scan and an authorized asset. Check Assets." />;
      }
      const baseline = original && detail ? detail : undefined;
      return (
        <>
          <ErrorNotice message={workspace.scannerError} />
          <NewScanPage
            baseline={baseline}
            key={`${original}:${route.projectId}:${route.scanner}:${route.branch}`}
            initialScanner={scannerIdSchema.safeParse(route.scanner).data}
            initialBranch={baseline ? baseline.sourceBranch ?? undefined : route.branch}
            projects={approvedProjects}
            scanners={scanners.filter((scanner) => !isLabScanner(scanner.id))}
            scannerLoading={workspace.scannerLoading}
            initialProject={baseline?.projectId ?? route.projectId}
            onStart={(id) => navigate("scans", { scanId: id, baselineScanId: original })}
            onAddAsset={() => navigate("assets")}
          />
        </>
      );
    }
    case "lab":
      return (
        <TestingLab
          projects={approvedProjects}
          scanners={scanners}
          onStart={(id) => navigate("scans", { scanId: id })}
        />
      );
    case "management":
      return (
        <VulnerabilityManagement
          key={route.findingId ?? route.projectId}
          initialFinding={route.findingId}
          planProject={route.projectId}
          projects={projects}
          revision={revision}
          onOpen={openFinding}
          navigate={navigate}
        />
      );
    case "cve":
      return (
        <CveMonitoring
          projects={projects}
          revision={revision}
          onOpen={openFinding}
          navigate={navigate}
        />
      );
    case "policies":
      return (
        <SecurityPoliciesPage
          key={route.projectId ?? "policies"}
          projects={projects}
          initialProject={route.projectId}
          revision={revision}
          navigate={navigate}
          refresh={refresh}
        />
      );
    case "gates":
      return (
        <SecurityGatesPage
          key={`${route.projectId}:${route.scanId}`}
          projects={projects}
          scans={scans}
          initialProject={route.projectId}
          initialScan={route.scanId}
          revision={revision}
          navigate={navigate}
          onOpenFinding={openFinding}
        />
      );
    case "githubActions":
      return (
        <GitHubActionsPage
          projects={projects}
          navigate={navigate}
          initialProject={route.projectId}
          key={route.projectId ?? "ci"}
        />
      );
    case "history":
      return (
        <Panel
          title="Recorded scans"
          description="Open an audit to inspect its report or delete a finished scan."
        >
          <HistoryTable
            scans={scans}
            projects={projects}
            onSelect={(scanId) => navigate("scans", { scanId })}
            onDelete={removeScan}
          />
        </Panel>
      );
    case "configurations":
      return (
        <ConfigurationsPage
          workspace={workspace}
          onDiscovery={() => navigate("discovery")}
        />
      );
    case "settings":
      return (
        <SettingsPage health={health} failed={failed} onRefresh={refresh} />
      );
  }
  if (!selected && workspace.loading) return <Loading />;
  const scanSelector = (
    <Panel>
      <ScanPicker
        scans={scans}
        projects={projects}
        selected={selected}
        showSourceCounts={page === "scans"}
        onSelect={(scanId) => navigate(page, { scanId })}
      />
    </Panel>
  );
  if (!selected)
    return (
      <div className="space-y-5">
        {page === "scans" && scanSelector}
        <Panel>
          <EmptyState
            title="No scans recorded"
            description="Start an authorized audit to populate this workspace."
            action={
              <button className={primary} onClick={() => navigate("newScan")}>
                New scan
              </button>
            }
          />
        </Panel>
      </div>
    );
  return (
    <div className="space-y-5">
      {scanSelector}
      <ErrorNotice message={workspace.detailError} />
      {detail &&
        !isActive(detail) &&
        (detail.status !== "completed" ||
          detail.runs.some(
            (run) =>
              run.status !== "completed" || (run.summary?.exceptions ?? 0) > 0,
          )) && (
          <div
            role="status"
            className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-sm text-amber-200"
          >
            <p>
              Partial coverage. One or more scanner runs or checks did not
              complete successfully.
            </p>
            {detail.runs
              .filter((run) => run.safeError)
              .map((run) => (
                <p key={run.id} className="mt-1 text-xs">
                  {run.safeError}
                </p>
              ))}
            {detail.runs.some(
              (run) =>
                run.scannerId.startsWith("zap-") &&
                run.safeError?.toLowerCase().includes("session"),
            ) && (
              <button
                className={`${secondary} mt-2`}
                onClick={() => navigate("lab")}
              >
                Open Testing Lab to reset ZAP
              </button>
            )}
          </div>
        )}
      {!detail ? (
        !workspace.detailError && <Loading label="Loading scan details…" />
      ) : page === "scans" ? (
        <ScanOverview
          key={selected}
          detail={detail}
          projects={projects}
          findings={findings}
          resultsLoaded={resultsLoaded}
          revision={revision}
          onRefresh={refresh}
          onDelete={removeScan}
          onRetest={() => navigate("newScan", { scanId: selected, baselineScanId: selected })}
          onVulnerabilities={() => navigate("vulnerabilities", scanParams)}
          baselineScanId={route.baselineScanId}
          onCompareScans={(scanId, baselineScanId) =>
            navigate("scans", { scanId, baselineScanId })
          }
          onOpenFinding={openFinding}
          onPolicies={(projectId) => navigate("policies", { projectId })}
        />
      ) : isActive(detail) ? (
        <Panel>
          <EmptyState
            title="Scan in progress"
            description="Results become available when scanner runs finish."
            action={
              <button
                className={primary}
                onClick={() => navigate("scans", scanParams)}
              >
                View progress
              </button>
            }
          />
        </Panel>
      ) : !resultsLoaded ? (
        !workspace.detailError && <Loading label="Loading scan results…" />
      ) : page === "reports" ? (
        <ReportPanel
          findings={findings}
          key={selected}
          scanId={selected}
          revision={revision}
          baselineScanId={route.baselineScanId}
          onCompareScans={(scanId, baselineScanId) =>
            navigate("reports", { scanId, baselineScanId })
          }
          onOpenFinding={openFinding}
          onPolicies={(projectId) => navigate("policies", { projectId })}
        />
      ) : page === "vulnerabilities" ? (
        <FindingsPage
          onRetest={detail.mode === "static" ? () => navigate("newScan", { scanId: selected, baselineScanId: selected }) : undefined}
          key={selected + (findingId ?? "")}
          findings={findings}
          runs={detail.runs}
          initialFinding={findingId}
          onReview={(id) =>
            navigate("memory", { ...scanParams, findingId: id })
          }
          onAi={(id) => navigate("ai", { ...scanParams, findingId: id })}
        />
      ) : page === "ai" ? (
        <AiPanel
          key={selected + (findingId ?? "")}
          scanId={selected}
          findings={findings}
          initialFindingId={findingId}
        />
      ) : (
        <MemoryPanel
          key={selected + (findingId ?? "")}
          projectId={detail.projectId}
          scanId={selected}
          findings={findings}
          initialFindingId={findingId}
          revision={revision}
          onReview={workspace.updateReview}
        />
      )}
    </div>
  );
}
