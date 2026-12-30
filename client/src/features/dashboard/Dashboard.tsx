import {
  ArrowRight,
  FolderOpen,
  ScanLine,
  ShieldAlert,
  Radar,
  Plus,
  ListChecks,
  Clock3,
  CircleCheck,
  Activity,
} from "lucide-react";
import type { Workspace } from "../../app/useWorkspace";
import { isActive } from "../../app/useWorkspace";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  primary,
  secondary,
  scannerNames,
  formatDate,
} from "../../components/ui";
import {
  DonutChart,
  HorizontalBars,
  ScanActivityChart,
  severityBreakdown,
  severityCounts,
  StackedChart,
} from "../../components/charts";
import { ProjectSecurityTrend } from "./ProjectSecurityTrend";
import { HistoryTable } from "../scans/ScanViews";
import { isOverdue } from "../vulnerabilities/AdvancedWorkflow";
import { useInventory } from "../vulnerabilities/useInventory";
import type { Page, RouteParams } from "../../app/navigation";

export function Dashboard({
  workspace,
  navigate,
  revision,
}: {
  workspace: Workspace;
  revision: number;
  navigate: (page: Page, params?: RouteParams) => void;
}) {
  const { inventory, error: inventoryError } = useInventory(revision);
  const {
    projects,
    scans,
    scanners,
    detail,
    findings,
    resultsLoaded,
    scannerLoading,
  } = workspace;
  const tracked = inventory?.findings ?? [];
  const observed = tracked.filter((row) => row.observation === "observed");
  const returned = observed.filter(row => row.lastReturn && row.reviewStatus !== "false_positive" &&
    row.workflow.status !== "accepted_risk").sort((a,b) =>
      Number(b.workflow.status === "resolved") - Number(a.workflow.status === "resolved") ||
      b.lastReturn!.returnedAt.localeCompare(a.lastReturn!.returnedAt));
  const open = tracked.filter((row) =>
    ["open", "in_progress"].includes(row.workflow.status),
  );
  const risk = observed.filter((row) =>
    ["critical", "high"].includes(row.severity),
  );
  const active = scans.filter(isActive).length;
  const available = scanners.filter((scanner) => scanner.available).length;
  const assetRisks = projects
    .map((project) => ({
      id: project.id,
      label: project.name,
      value: risk.filter((row) => row.projectId === project.id).length,
      color: "#fb923c",
    }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);
  const selectedProject = projects.find(
    (project) => project.id === detail?.projectId,
  );
  const workflowSlices = [
    {
      label: "Open",
      color: "#fb923c",
      value: tracked.filter((row) => row.workflow.status === "open").length,
    },
    {
      label: "In progress",
      color: "#60a5fa",
      value: tracked.filter((row) => row.workflow.status === "in_progress")
        .length,
    },
    {
      label: "Accepted risk",
      color: "#eab308",
      value: tracked.filter((row) => row.workflow.status === "accepted_risk")
        .length,
    },
    {
      label: "Resolved",
      color: "#52dcc1",
      value: tracked.filter((row) => row.workflow.status === "resolved").length,
    },
  ];
  const statistics = [
    {
      label: "Authorized assets",
      value: workspace.loading && !projects.length ? "—" : projects.length,
      icon: FolderOpen,
      tone: "blue",
      detail: `${
        projects.filter((project) => project.sourceType === "github").length
      } GitHub repositories`,
      page: "assets" as const,
    },
    {
      label: "Open findings",
      value: inventory ? open.length : "—",
      icon: ListChecks,
      tone: "amber",
      detail: inventory
        ? `${tracked.filter(isOverdue).length} overdue`
        : "Awaiting inventory",
      page: "management" as const,
    },
    {
      label: "High / critical observed",
      value: inventory ? risk.length : "—",
      icon: ShieldAlert,
      tone: "red",
      detail: "Latest recorded observations",
      page: "management" as const,
    },
    {
      label: "Recent scans",
      value: workspace.loading && !scans.length ? "—" : scans.length,
      icon: ScanLine,
      tone: "mint",
      detail: `${active} queued or running${
        scans.length >= 200 ? " · Latest 200" : ""
      }`,
      page: "history" as const,
    },
  ];
  return (
    <div className="space-y-5">
      <ErrorNotice message={inventoryError} />
      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {statistics.map(
          ({ label, value, icon: Icon, tone, detail: caption, page }) => (
            <button
              key={label}
              type="button"
              className="app-stat dashboard-stat text-left"
              onClick={() => navigate(page)}
            >
              <div className="flex items-center justify-between gap-3">
                <span className="app-stat-icon" data-tone={tone}>
                  <Icon size={20} strokeWidth={1.8} />
                </span>
                <ArrowRight size={15} className="text-slate-500" />
              </div>
              <div className="mt-2.5 text-3xl font-semibold tracking-tight text-slate-50">
                {typeof value === "number" ? value.toLocaleString() : value}
              </div>
              <p className="mt-1 text-[13px] font-medium text-slate-200">
                {label}
              </p>
              <p className="mt-1.5 text-xs text-slate-400">{caption}</p>
            </button>
          ),
        )}
      </div>
      {returned.length > 0 && (
        <Panel title={"Returning findings · " + returned.length}
          description="Still present after a gap in comparable scans. Resolved items appear first. Accepted risks and false positives are hidden.">
          <div className="max-h-80 divide-y divide-slate-700 overflow-auto">
            {returned.map(row => {
              const event = row.lastReturn!;
              return (
                <article key={row.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0 flex-1 basis-64">
                    <p className="text-xs text-slate-400">
                      {projects.find(project => project.id === row.projectId)?.name ?? "Asset"} · {row.branch ?? "local"} · {row.scannerId}
                    </p>
                    <h4 className="my-1 break-words text-sm font-medium">{row.title}</h4>
                    <p className="text-xs text-slate-400">
                      Last absent {new Date(event.absentAt).toLocaleString()} → Reported again {new Date(event.returnedAt).toLocaleString()}
                    </p>
                  </div>
                  {row.workflow.status === "resolved" && <span className="text-xs text-amber-300">Marked resolved</span>}
                  <button className={secondary} onClick={() => navigate("scans", {
                    scanId: event.returnedId, baselineScanId: event.absentId,
                  })}>Compare scans</button>
                  <button className={secondary} onClick={() => navigate("management", {
                    findingId: row.findingId,
                  })}>Review workflow</button>
                </article>
              );
            })}
          </div>
        </Panel>
      )}
      <div className="grid items-stretch gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,1.3fr)]">
        <Panel
          title="Finding severity"
          description="Observed findings across recorded assets and scanner scopes."
          action={
            <button
              className={secondary}
              onClick={() => navigate("management")}
            >
              Findings <ArrowRight size={14} />
            </button>
          }
        >
          {!inventory ? (
            inventoryError ? (
              <EmptyState title="Inventory unavailable" />
            ) : (
              <Loading />
            )
          ) : (
            <>
              <DonutChart
                label="Observed findings by severity"
                slices={severityBreakdown(severityCounts(observed))}
                centerLabel="observed"
              />
              <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-slate-700/70 pt-3 text-xs text-slate-400">
                <span className="text-slate-200 font-semibold">
                  {tracked.length.toLocaleString()} tracked
                </span>
                <span>
                  {
                    tracked.filter((row) => row.observation === "inconclusive")
                      .length
                  }{" "}
                  inconclusive
                </span>
                <span>
                  {
                    tracked.filter((row) => row.observation === "not_observed")
                      .length
                  }{" "}
                  not observed
                </span>
              </div>
            </>
          )}
        </Panel>
        <Panel
          title="Scan activity"
          description="Recorded scan attempts by day and outcome."
          action={<Activity size={20} className="text-teal-300" />}
        >
          {workspace.loading && !scans.length ? (
            <Loading />
          ) : (
            <ScanActivityChart scans={scans} />
          )}
        </Panel>
      </div>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel
          title="Remediation progress"
          description="Human workflow status across all tracked findings."
          action={
            <button
              className={secondary}
              onClick={() => navigate("management")}
            >
              Manage <ArrowRight size={14} />
            </button>
          }
        >
          {inventory ? (
            <>
              <StackedChart
                label="Remediation workflow distribution"
                slices={workflowSlices}
              />
              <div className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-700/70 pt-4">
                <div className="flex items-center gap-2">
                  <Clock3 size={17} className="text-orange-300" />
                  <div>
                    <p className="font-semibold text-slate-100">
                      {tracked.filter(isOverdue).length}
                    </p>
                    <p className="text-xs text-slate-400">Overdue</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <CircleCheck size={17} className="text-teal-300" />
                  <div>
                    <p className="font-semibold text-slate-100">
                      {
                        tracked.filter(
                          (row) => row.observation === "not_observed",
                        ).length
                      }
                    </p>
                    <p className="text-xs text-slate-400">
                      Not observed on retest
                    </p>
                  </div>
                </div>
              </div>
            </>
          ) : inventoryError ? (
            <EmptyState title="Workflow unavailable" />
          ) : (
            <Loading />
          )}
        </Panel>
        <Panel
          title="High / critical by asset"
          description="Top five assets by observed high and critical findings."
          action={
            <button className={secondary} onClick={() => navigate("assets")}>
              Assets <ArrowRight size={14} />
            </button>
          }
        >
          {inventory ? (
            assetRisks.length ? (
              <HorizontalBars
                slices={assetRisks}
                label="High and critical observations by asset"
              />
            ) : (
              <EmptyState title="No registered assets" />
            )
          ) : inventoryError ? (
            <EmptyState title="Asset risk unavailable" />
          ) : (
            <Loading />
          )}
        </Panel>
      </div>
      <ProjectSecurityTrend
        projects={projects}
        revision={revision}
        initialProjectId={detail?.projectId}
        scanRevision={scans
          .map((scan) => `${scan.id}:${scan.status}`)
          .join(",")}
        onOpenScan={(scanId) => navigate("reports", { scanId })}
      />
      <Panel
        title="Recent scans"
        description="Latest audit activity and outcomes."
        action={
          <button className={secondary} onClick={() => navigate("history")}>
            View history <ArrowRight size={14} />
          </button>
        }
      >
        <HistoryTable
          compact
          scans={scans}
          projects={projects}
          onSelect={(id) => navigate("scans", { scanId: id })}
        />
      </Panel>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,1.3fr)]">
        <Panel
          title="Selected scan findings"
          description={
            detail
              ? `${selectedProject?.name ?? "Project"} · ${formatDate(
                  detail.createdAt,
                )}`
              : "Select a scan from recent activity."
          }
          action={detail && <Badge value={detail.status} />}
        >
          {!detail ? (
            workspace.loading ? (
              <Loading />
            ) : (
              <EmptyState
                title="No scan selected"
                description="Start an audit to see its finding distribution."
                action={
                  <button
                    className={primary}
                    onClick={() => navigate("newScan")}
                  >
                    <Plus size={16} /> New scan
                  </button>
                }
              />
            )
          ) : !resultsLoaded ? (
            <Loading
              label={
                isActive(detail) ? "Scan in progress…" : "Loading findings…"
              }
            />
          ) : (
            <>
              <DonutChart
                label="Selected scan severity"
                slices={severityBreakdown(severityCounts(findings))}
                centerLabel="reported"
              />
              <button
                className={`${secondary} mt-4`}
                onClick={() => navigate("reports", { scanId: detail.id })}
              >
                Open report <ArrowRight size={14} />
              </button>
            </>
          )}
        </Panel>
        <Panel
          title="Scanner availability"
          description="Installed and version-approved tools."
          action={
            <button className={secondary} onClick={() => navigate("discovery")}>
              Explore <ArrowRight size={14} />
            </button>
          }
        >
          {scannerLoading && !scanners.length ? (
            <Loading />
          ) : !scanners.length ? (
            <EmptyState title="Scanner data unavailable" />
          ) : (
            <>
              <div className="mb-4 flex items-center gap-3">
                <span className="app-stat-icon" data-tone="mint">
                  <Radar size={20} />
                </span>
                <strong className="text-2xl">
                  {available}/{scanners.length}
                </strong>
                <span className="text-xs text-slate-400">available</span>
                <div className="ml-auto h-2 w-24 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-teal-400"
                    style={{ width: `${(available / scanners.length) * 100}%` }}
                  />
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {scanners.map((scanner) => (
                  <div
                    key={scanner.id}
                    className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-slate-700/75 bg-slate-950/25 p-2.5"
                  >
                    <div className="min-w-0">
                      <p
                        className="truncate text-xs font-medium text-slate-200"
                        title={scannerNames[scanner.id] ?? scanner.id}
                      >
                        {scannerNames[scanner.id] ?? scanner.id}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {scanner.version ?? "—"}
                      </p>
                    </div>
                    <Badge
                      value={scanner.available ? "available" : "unavailable"}
                    />
                  </div>
                ))}
              </div>
            </>
          )}
        </Panel>
      </div>
    </div>
  );
}
