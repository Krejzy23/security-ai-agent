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
import { AssetsPage } from "../assets/AssetsPage";
import { TestingLab } from "../lab/TestingLab";
import { NewScanPage } from "../scans/NewScanPage";
import { HistoryTable, ScanOverview, ScanPicker } from "../scans/ScanViews";
import { FindingsPage } from "../findings/FindingsPage";
import {
  VulnerabilityManagement,
  CveMonitoring,
} from "../vulnerabilities/VulnerabilityViews";
import {
  SecurityPoliciesPage,
  SecurityGatesPage,
} from "../security-policies/SecurityPolicies";
import { GitHubActionsPage } from "../github-actions/GitHubActionsPage";
import { ReportPanel } from "../reports/ReportPanel";
import { AiPanel } from "../ai/AiPanel";
import { MemoryPanel } from "../memory/MemoryPanel";
import {
  ConfigurationsPage,
  DiscoveryPage,
  SettingsPage,
} from "../settings/SettingsViews";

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
          projects={projects}
          onRegistered={refresh}
          onScan={(projectId) => navigate("newScan", { projectId })}
        />
      );
    case "discovery":
      return <DiscoveryPage workspace={workspace} onRefresh={refresh} />;
    case "newScan":
      return (
        <>
          <ErrorNotice message={workspace.scannerError} />
          <NewScanPage
            key={`${route.projectId}:${route.scanner}:${route.branch}`}
            initialScanner={scannerIdSchema.safeParse(route.scanner).data}
            initialBranch={route.branch}
            projects={projects}
            scanners={scanners.filter((scanner) => !isLabScanner(scanner.id))}
            scannerLoading={workspace.scannerLoading}
            initialProject={route.projectId}
            onStart={(id) => navigate("scans", { scanId: id })}
            onAddAsset={() => navigate("assets")}
          />
        </>
      );
    case "lab":
      return (
        <TestingLab
          projects={projects}
          scanners={scanners}
          onStart={(id) => navigate("scans", { scanId: id })}
        />
      );
    case "management":
      return (
        <VulnerabilityManagement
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
