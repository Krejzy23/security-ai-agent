import { useEffect, useState } from "react";
import {
  Activity,
  CircleCheck,
  Clock3,
  Eye,
  ListChecks,
  Repeat2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  assetCriticalities,
  workflowPriorities,
  workflowStatuses,
  type AssetCriticality,
  type BulkWorkflowInput,
  type Vulnerability,
  type VulnerabilityDetail,
  type VulnerabilityInventory,
  type Workflow,
} from "@appsec/shared";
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
import { vulnerabilityApi, type Project } from "../../lib/audit";

// A due date remains valid through that calendar day in the user's local timezone.
export function isOverdue(item: Vulnerability) {
  const now = new Date();
  const today = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(
    2,
    "0",
  )}-${String(now.getDate()).padStart(2, "0")}`;
  return (
    (item.workflow.status === "open" ||
      item.workflow.status === "in_progress") &&
    item.workflow.dueDate !== null &&
    item.workflow.dueDate < today
  );
}

export function ManagementMetrics({ rows }: { rows: Vulnerability[] }) {
  const metrics = [
    ["Tracked", rows.length],
    [
      "Open / in progress",
      rows.filter((row) =>
        ["open", "in_progress"].includes(row.workflow.status),
      ).length,
    ],
    [
      "Resolved",
      rows.filter((row) => row.workflow.status === "resolved").length,
    ],
    [
      "Accepted risk",
      rows.filter((row) => row.workflow.status === "accepted_risk").length,
    ],
    ["Overdue", rows.filter(isOverdue).length],
    [
      "Reappeared",
      rows.filter(
        (row) => row.recurrenceCount > 0 && row.observation === "observed",
      ).length,
    ],
    [
      "Resolved but observed",
      rows.filter(
        (row) =>
          row.workflow.status === "resolved" && row.observation === "observed",
      ).length,
    ],
    [
      "Not observed on retest",
      rows.filter((row) => row.observation === "not_observed").length,
    ],
  ] as const;
  const icons = [
    Activity,
    ListChecks,
    CircleCheck,
    ShieldCheck,
    Clock3,
    Repeat2,
    ShieldAlert,
    Eye,
  ];
  const tones = [
    "blue",
    "amber",
    "mint",
    "amber",
    "red",
    "amber",
    "red",
    "mint",
  ];
  return (
    <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
      {metrics.map(([label, total], index) => {
        const Icon = icons[index]!;
        return (
          <div key={label} className="app-stat">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="app-stat-icon" data-tone={tones[index]}>
                <Icon size={18} />
              </span>
              <strong className="text-2xl tracking-tight sm:text-3xl">
                {total.toLocaleString()}
              </strong>
            </div>
            <p className="mt-3 text-xs font-medium text-slate-300">{label}</p>
          </div>
        );
      })}
    </div>
  );
}

export function AssetCriticalityEditor({
  projects,
  inventory,
  onSaved,
}: {
  projects: Project[];
  inventory: VulnerabilityInventory;
  onSaved: () => void;
}) {
  const [projectId, setProjectId] = useState("");
  const [value, setValue] = useState<AssetCriticality>("normal");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <Panel
      title="Asset criticality"
      description="Set business importance to adjust the suggested remediation priority. Manual priority remains explicitly editable."
    >
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          setBusy(true);
          setError("");
          void vulnerabilityApi
            .setCriticality(projectId, value)
            .then(onSaved)
            .catch((reason) =>
              setError(
                reason instanceof Error ? reason.message : "Update failed",
              ),
            )
            .finally(() => setBusy(false));
        }}
      >
        <label className="min-w-48 flex-1 text-sm">
          Asset
          <select
            className={field}
            disabled={busy}
            value={projectId}
            onChange={(event) => {
              setProjectId(event.target.value);
              setValue(
                inventory.assetRisks.find(
                  (row) => row.projectId === event.target.value,
                )?.criticality ?? "normal",
              );
            }}
          >
            <option value="">Select asset</option>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name} ·{" "}
                {inventory.assetRisks.find(
                  (row) => row.projectId === project.id,
                )?.criticality ?? "normal"}
              </option>
            ))}
          </select>
        </label>
        <label className="min-w-36 text-sm">
          Criticality
          <select
            className={field}
            value={value}
            disabled={busy || !projectId}
            onChange={(event) =>
              setValue(event.target.value as AssetCriticality)
            }
          >
            {assetCriticalities.map((level) => (
              <option key={level}>{level}</option>
            ))}
          </select>
        </label>
        <button className={secondary} disabled={busy || !projectId}>
          {busy ? "Saving…" : "Save criticality"}
        </button>
      </form>
      <ErrorNotice message={error} />
    </Panel>
  );
}

export function BulkWorkflowEditor({
  rows,
  onSaved,
  onClear,
}: {
  rows: Vulnerability[];
  onSaved: (results: { id: string; workflow: Workflow }[]) => void;
  onClear: () => void;
}) {
  const [status, setStatus] = useState("");
  const [priority, setPriority] = useState("");
  const [applyAssignee, setApplyAssignee] = useState(false);
  const [assignee, setAssignee] = useState("");
  const [applyDue, setApplyDue] = useState(false);
  const [due, setDue] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const patch: BulkWorkflowInput["patch"] = {
    ...(status ? { status: status as Workflow["status"] } : {}),
    ...(priority ? { priority: priority as Workflow["priority"] } : {}),
    ...(applyAssignee ? { assignee } : {}),
    ...(applyDue ? { dueDate: due || null } : {}),
  };
  return (
    <div className="mb-4 space-y-3 rounded-lg border border-teal-700/60 p-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">
          Bulk edit · {rows.length} selected
        </h3>
        <button className={secondary} disabled={busy} onClick={onClear}>
          Clear selection
        </button>
      </div>
      <form
        className="space-y-3"
        onSubmit={(event) => {
          event.preventDefault();
          setBusy(true);
          setError("");
          void vulnerabilityApi
            .bulk({
              targets: rows.map((row) => ({
                id: row.id,
                expectedUpdatedAt: row.workflow.updatedAt,
              })),
              patch,
              reason,
            })
            .then(onSaved)
            .catch((error) =>
              setError(
                error instanceof Error ? error.message : "Bulk update failed",
              ),
            )
            .finally(() => setBusy(false));
        }}
      >
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <label className="text-sm">
            Status
            <select
              className={field}
              value={status}
              onChange={(event) => setStatus(event.target.value)}
            >
              <option value="">Keep current</option>
              {workflowStatuses.map((value) => (
                <option key={value} value={value}>
                  {value.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            Priority
            <select
              className={field}
              value={priority}
              onChange={(event) => setPriority(event.target.value)}
            >
              <option value="">Keep current</option>
              {workflowPriorities.map((value) => (
                <option key={value}>{value}</option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            <input
              type="checkbox"
              checked={applyAssignee}
              onChange={(event) => setApplyAssignee(event.target.checked)}
            />{" "}
            Set assignee
            <input
              className={field}
              aria-label="Bulk assignee"
              disabled={!applyAssignee}
              maxLength={100}
              value={assignee}
              onChange={(event) => setAssignee(event.target.value)}
              placeholder="Empty clears assignee"
            />
          </label>
          <label className="text-sm">
            <input
              type="checkbox"
              checked={applyDue}
              onChange={(event) => setApplyDue(event.target.checked)}
            />{" "}
            Set due date
            <input
              className={field}
              aria-label="Bulk due date"
              disabled={!applyDue}
              type="date"
              value={due}
              onChange={(event) => setDue(event.target.value)}
            />
          </label>
        </div>
        <label className="block text-sm">
          Change reason
          <input
            className={field}
            maxLength={1000}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            required={status === "accepted_risk"}
          />
        </label>
        <ErrorNotice message={error} />
        <button
          className={primary}
          disabled={busy || rows.length === 0 || !Object.keys(patch).length}
        >
          {busy ? "Applying…" : `Apply to ${rows.length} findings`}
        </button>
      </form>
    </div>
  );
}

export function VulnerabilityTimeline({
  item,
  revision,
  navigate,
  onOpen,
}: {
  item: Vulnerability;
  revision: number;
  navigate: (scanId: string, baselineScanId?: string) => void;
  onOpen: (scanId: string, findingId: string) => void;
}) {
  const [detail, setDetail] = useState<VulnerabilityDetail>();
  const [error, setError] = useState("");
  const [historyOffset, setHistoryOffset] = useState(0);
  const [retestOffset, setRetestOffset] = useState(0);
  useEffect(() => {
    let disposed = false;
    setError("");
    setDetail(undefined);
    void vulnerabilityApi
      .detail(item.id, historyOffset, retestOffset)
      .then((value) => {
        if (!disposed) setDetail(value);
      })
      .catch((reason) => {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "History unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [item.id, item.workflow.updatedAt, revision, historyOffset, retestOffset]);
  if (!detail)
    return (
      <>
        <ErrorNotice message={error} />
        {!error && <Loading label="Loading workflow and retest history…" />}
      </>
    );
  return (
    <div className="mt-5 grid gap-4">
      <Panel
        title="Workflow history"
        description="Recorded human changes, newest first."
      >
        {!detail.history.length ? (
          <EmptyState title="No recorded workflow changes" />
        ) : (
          <div className="max-h-96 space-y-3 overflow-y-auto">
            {detail.history.map((event) => (
              <div
                key={event.id}
                className="rounded-lg border border-slate-700 p-3 text-xs space-y-1"
              >
                <p className="text-slate-400">{formatDate(event.createdAt)}</p>
                {event.previous ? (
                  <>
                    {(
                      [
                        "status",
                        "priority",
                        "assignee",
                        "dueDate",
                        "note",
                      ] as const
                    )
                      .filter(
                        (key) => event.previous?.[key] !== event.current[key],
                      )
                      .map((key) => (
                        <p key={key} className="break-words">
                          <span className="capitalize text-slate-400">
                            {key === "dueDate" ? "Due date" : key}
                          </span>{" "}
                          · {event.previous?.[key] || "—"} →{" "}
                          {event.current[key] || "—"}
                        </p>
                      ))}
                  </>
                ) : (
                  <p>
                    Existing workflow imported ·{" "}
                    {event.current.status.replaceAll("_", " ")}
                  </p>
                )}
                {event.verification && (
                  <div className="space-y-1 break-all rounded-lg border border-teal-800 p-3">
                    <p className="text-teal-300">Manually confirmed · {formatDate(event.createdAt)}</p>
                    <p>Original · {event.verification.baselineId} · {event.verification.baselineRevision ?? "No commit recorded"}</p>
                    <p>Retest · {event.verification.retestId} · {event.verification.retestRevision ?? "No commit recorded"}</p>
                    <button className={secondary} onClick={() => navigate(event.verification!.retestId, event.verification!.baselineId)}>Open comparison</button>
                  </div>
                )}
                {!event.verification && event.reason && (
                  <p className="break-words text-slate-300">{event.reason}</p>
                )}
              </div>
            ))}
          </div>
        )}
        <HistoryPaging
          offset={historyOffset}
          total={detail.historyTotal}
          onChange={setHistoryOffset}
        />
      </Panel>
      <Panel
        title="Scanner / retest history"
        description="Recorded attempts in this finding’s scanner scope. Absence only counts when versions and checks are comparable."
      >
        {!detail.retests.length ? (
          <EmptyState title="No recorded observations" />
        ) : (
          <div className="max-h-96 space-y-3 overflow-y-auto">
            {detail.retests.map((run) => (
              <div
                key={run.runId}
                className="rounded-lg border border-slate-700 p-3 text-xs space-y-2"
              >
                <div className="flex flex-wrap gap-2">
                  <Badge value={run.observation} />
                  <Badge value={run.scannerStatus} />
                </div>
                <p>
                  {formatDate(run.createdAt)} ·{" "}
                  {run.version ?? "Unknown version"}
                </p>
                <p className="break-all font-mono text-slate-400">Scan {run.scanId}</p>
                {run.revision && (
                  <p className="break-all text-slate-400">
                    Commit {run.revision}
                  </p>
                )}
                <div className="flex flex-wrap gap-2">
                  <button
                    className={secondary}
                    onClick={() => navigate(run.scanId)}
                  >
                    Scan report
                  </button>
                  {item.mode === "static" && run.scanId !== item.scanId && run.createdAt >= item.lastSeen &&
                    !["running", "queued"].includes(run.scannerStatus) && (
                      <button className={secondary} onClick={() => navigate(run.scanId, item.scanId)}>Compare evidence</button>
                    )}
                  {run.findingId && (
                    <button
                      className={secondary}
                      onClick={() => onOpen(run.scanId, run.findingId!)}
                    >
                      Evidence
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        <HistoryPaging
          offset={retestOffset}
          total={detail.retestTotal}
          onChange={setRetestOffset}
        />
      </Panel>
    </div>
  );
}
function HistoryPaging({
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
