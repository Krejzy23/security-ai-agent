import { useEffect, useRef, useState } from "react";
import { Bell, CalendarClock, Pause } from "lucide-react";
import {
  monitorIntervals,
  type CveMonitor,
  type CveSchedule,
} from "@appsec/shared";
import { cveApi, type Project } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  field,
  formatDate,
  primary,
  secondary,
} from "../../components/ui";

const intervalLabels = {
  6: "Every 6 hours",
  24: "Every 24 hours",
  168: "Every 7 days",
};
const label = (projects: Project[], projectId: string, branch: string | null) =>
  `${
    projects.find((project) => project.id === projectId)?.name ??
    "Registered asset"
  }${branch ? ` · ${branch}` : ""}`;
const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : "Monitoring request failed";

export function CveAutomation({
  projects,
  revision,
  onScan,
  onResults,
}: {
  projects: Project[];
  revision: number;
  onScan: (id: string) => void;
  onResults: () => void;
}) {
  const [monitor, setMonitor] = useState<CveMonitor>();
  const [reload, setReload] = useState(0);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [alertOffset, setAlertOffset] = useState(0);
  const [runOffset, setRunOffset] = useState(0);
  const [projectId, setProjectId] = useState("");
  const [branch, setBranch] = useState("");
  const [interval, setIntervalHours] = useState<6 | 24 | 168>(24);
  const [network, setNetwork] = useState(false);
  const [github, setGithub] = useState(false);
  const latestRun = useRef<string | undefined>(undefined);
  const resultsCallback = useRef(onResults);
  resultsCallback.current = onResults;
  useEffect(() => {
    let disposed = false;
    let pending = false;
    const update = async () => {
      if (pending) return;
      pending = true;
      try {
        const value = await cveApi.inbox(alertOffset, runOffset);
        if (disposed) return;
        const terminal =
          runOffset === 0
            ? value.runs.find((run) => run.finishedAt !== null)
            : undefined;
        const key = terminal ? `${terminal.id}:${terminal.status}` : "";
        if (
          runOffset === 0 &&
          latestRun.current !== undefined &&
          latestRun.current !== key
        )
          resultsCallback.current();
        if (runOffset === 0) latestRun.current = key;
        setMonitor(value);
        setError("");
      } catch (reason) {
        if (!disposed) setError(errorMessage(reason));
      } finally {
        pending = false;
      }
    };
    void update();
    const timer = window.setInterval(() => {
      void update();
    }, 15000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [revision, reload, alertOffset, runOffset]);
  const project = projects.find((row) => row.id === projectId);
  const remote = project?.sourceType === "github";
  const ready =
    !!project && project.approval !== "revoked" && network && (!remote || (github && !!branch.trim())) && !busy;
  const resetConsent = () => {
    setNetwork(false);
    setGithub(false);
  };
  const refresh = () => setReload((value) => value + 1);
  const configure = (schedule: CveSchedule) => {
    setProjectId(schedule.projectId);
    setBranch(schedule.branch ?? "");
    setIntervalHours(schedule.intervalHours);
    resetConsent();
  };
  const action = async (operation: () => Promise<unknown>) => {
    setBusy(true);
    setActionError("");
    try {
      await operation();
      refresh();
    } catch (reason) {
      setActionError(errorMessage(reason));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-5">
      <ErrorNotice message={error} />
      <ErrorNotice message={actionError} />
      <Panel
        title="Scheduled dependency checks"
        description="OSV-Scanner checks the authorized lockfile while the local backend is running. The first check is due immediately and missed intervals are coalesced into one check."
      >
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (!project || !ready) return;
            void action(async () => {
              await cveApi.enable({
                projectId,
                ...(remote ? { branch } : {}),
                intervalHours: interval,
                networkConsent: true,
                githubConsent: !!remote && github,
              });
              resetConsent();
            });
          }}
        >
          <div className="grid gap-3 md:grid-cols-3">
            <label className="text-sm">
              Authorized asset
              <select
                className={field}
                value={projectId}
                disabled={busy}
                onChange={(event) => {
                  setProjectId(event.target.value);
                  setBranch(
                    projects.find((row) => row.id === event.target.value)
                      ?.defaultBranch ?? "",
                  );
                  resetConsent();
                }}
              >
                <option value="">Select asset</option>
                {projects.filter(row => row.approval !== "revoked").map((row) => (
                  <option key={row.id} value={row.id}>
                    {row.name} · {row.sourceType}
                  </option>
                ))}
              </select>
            </label>
            {remote && (
              <label className="text-sm">
                Exact branch
                <input
                  className={field}
                  readOnly={project?.approval === "browser"}
                  value={branch}
                  maxLength={200}
                  disabled={busy}
                  onChange={(event) => {
                    setBranch(event.target.value);
                    resetConsent();
                  }}
                  required
                />
              </label>
            )}
            <label className="text-sm">
              Frequency
              <select
                className={field}
                value={interval}
                disabled={busy}
                onChange={(event) => {
                  setIntervalHours(
                    Number(event.target.value) as typeof interval,
                  );
                  resetConsent();
                }}
              >
                {monitorIntervals.map((hours) => (
                  <option key={hours} value={hours}>
                    {intervalLabels[hours]}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input
              className="mt-1"
              type="checkbox"
              checked={network}
              disabled={!project || busy}
              onChange={(event) => setNetwork(event.target.checked)}
            />
            <span>
              I authorize recurring transmission of dependency names and
              versions to OSV for this asset and frequency until I pause the
              schedule.
            </span>
          </label>
          {remote && (
            <label className="flex items-start gap-2 text-sm">
              <input
                className="mt-1"
                type="checkbox"
                checked={github}
                disabled={busy}
                onChange={(event) => setGithub(event.target.checked)}
              />
              <span>
                I authorize recurring isolated GitHub fetches of this exact
                branch.
              </span>
            </label>
          )}
          <button className={primary} disabled={!ready}>
            <CalendarClock size={16} />
            {busy ? "Saving…" : "Enable / update schedule"}
          </button>
        </form>
        {!monitor ? (
          !error && <Loading />
        ) : (
          <div className="mt-5 space-y-3">
            {!monitor.schedules.length ? (
              <EmptyState
                title="No scheduled checks"
                description="Select an authorized asset and approve recurring access to enable checks."
              />
            ) : (
              monitor.schedules.map((schedule) => (
                <div
                  key={schedule.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-700 p-3"
                >
                  <div className="min-w-0 flex-1">
                    <p className="break-words text-sm font-medium">
                      {label(projects, schedule.projectId, schedule.branch)}
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      {intervalLabels[schedule.intervalHours]} ·{" "}
                      {schedule.nextRunAt
                        ? `Next due ${formatDate(schedule.nextRunAt)}`
                        : "Paused"}{" "}
                      · Consent {formatDate(schedule.consentAt)}
                    </p>
                  </div>
                  <Badge value={schedule.enabled ? "enabled" : "paused"} />
                  <button
                    className={secondary}
                    disabled={busy}
                    onClick={() => configure(schedule)}
                  >
                    {schedule.enabled ? "Configure" : "Prepare resume"}
                  </button>
                  {schedule.enabled && (
                    <button
                      className={secondary}
                      disabled={busy}
                      onClick={() =>
                        void action(() => cveApi.pause(schedule.id))
                      }
                    >
                      <Pause size={14} /> Pause
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        )}
      </Panel>
      {monitor && (
        <>
          <Panel
            title={`CVE alerts · ${monitor.unread} unread`}
            description="Newly observed CVE–package pairs in each monitored asset and branch. Existing successful OSV results establish the starting history; a failed check never generates alerts."
          >
            {!monitor.alerts.length ? (
              <EmptyState
                title="No CVE alerts"
                description="New scanner-reported CVE detections will appear here."
              />
            ) : (
              <div className="space-y-2">
                {monitor.alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className={`flex flex-wrap items-center gap-3 rounded-lg border p-3 ${
                      alert.readAt
                        ? "border-slate-700"
                        : "border-teal-700/70 bg-teal-950/20"
                    }`}
                  >
                    {!alert.readAt && (
                      <Bell size={16} className="text-teal-300" />
                    )}
                    <div className="min-w-0 flex-1">
                      <p className="break-all font-medium text-teal-200">
                        {alert.cve}{" "}
                        <span className="text-sm text-slate-300">
                          {alert.packageName} {alert.packageVersion ?? ""}
                        </span>
                      </p>
                      <p className="text-xs text-slate-400">
                        {label(projects, alert.projectId, alert.branch)} · First
                        detected {formatDate(alert.firstSeen)}
                      </p>
                    </div>
                    <Badge value={alert.severity} />
                    {alert.scanId && (
                      <button
                        className={secondary}
                        onClick={() => onScan(alert.scanId!)}
                      >
                        Scan evidence
                      </button>
                    )}
                    {alert.readAt ? (
                      <Badge value="read" />
                    ) : (
                      <button
                        className={secondary}
                        disabled={busy}
                        onClick={() => void action(() => cveApi.read(alert.id))}
                      >
                        Mark read
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
            <Paging
              offset={alertOffset}
              total={monitor.alertTotal}
              onChange={setAlertOffset}
            />
          </Panel>
          <Panel
            title="Scheduled check history"
            description="Recorded outcomes, including failed and cancelled checks. Counts refer to distinct CVE–package pairs."
          >
            {!monitor.runs.length ? (
              <EmptyState title="No scheduled runs yet" />
            ) : (
              <div className="space-y-2">
                {monitor.runs.map((run) => {
                  const schedule = monitor.schedules.find(
                    (row) => row.id === run.scheduleId,
                  );
                  return (
                    <div
                      key={run.id}
                      className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-700 p-3"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium">
                          {schedule
                            ? label(
                                projects,
                                schedule.projectId,
                                schedule.branch,
                              )
                            : "Monitoring scope"}
                        </p>
                        <p className="text-xs text-slate-400">
                          {formatDate(run.startedAt)}
                          {run.finishedAt
                            ? ` · Finished ${formatDate(run.finishedAt)}`
                            : ""}
                          {run.cveCount !== null
                            ? ` · ${run.cveCount} detected · ${run.newCount} new`
                            : ""}
                        </p>
                        {run.error && (
                          <p className="mt-1 text-xs text-amber-300">
                            {run.error}
                          </p>
                        )}
                      </div>
                      <Badge value={run.status} />
                      {run.scanId && (
                        <button
                          className={secondary}
                          onClick={() => onScan(run.scanId!)}
                        >
                          View scan
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            <Paging
              offset={runOffset}
              total={monitor.runTotal}
              onChange={setRunOffset}
            />
          </Panel>
        </>
      )}
    </div>
  );
}
function Paging({
  offset,
  total,
  onChange,
}: {
  offset: number;
  total: number;
  onChange: (offset: number) => void;
}) {
  if (total <= 50 && offset === 0) return null;
  return (
    <div className="mt-3 flex items-center justify-between gap-2 text-xs">
      <button
        className={secondary}
        disabled={!offset}
        onClick={() => onChange(Math.max(0, offset - 50))}
      >
        Previous
      </button>
      <span>
        {offset + 1}–{Math.min(offset + 50, total)} of {total}
      </span>
      <button
        className={secondary}
        disabled={offset + 50 >= total}
        onClick={() => onChange(offset + 50)}
      >
        Next
      </button>
    </div>
  );
}
