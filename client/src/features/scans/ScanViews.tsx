import { useEffect, useRef, useState } from "react";
import { ArrowRight, GitFork, HardDrive, Search, Trash2 } from "lucide-react";
import type { Project, Scan } from "../../lib/audit";
import { Badge, EmptyState, ErrorNotice, field, formatDate, scannerNames, secondary } from "../../components/ui";
import { isActive } from "../../app/useWorkspace";

export function ScanPicker({
  scans,
  projects,
  selected,
  onSelect,
  terminalOnly = false,
  showSourceCounts = false,
}: {
  scans: Scan[];
  projects: Project[];
  selected: string;
  onSelect: (id: string) => void;
  terminalOnly?: boolean;
  showSourceCounts?: boolean;
}) {
  const eligible = terminalOnly
    ? scans.filter((scan) => !isActive(scan))
    : scans;
  const projectById = new Map(projects.map((project) => [project.id, project]));
  const localScans = eligible.filter(
    (scan) => projectById.get(scan.projectId)?.sourceType === "local",
  );
  const githubScans = eligible.filter(
    (scan) => projectById.get(scan.projectId)?.sourceType === "github",
  );
  const otherScans = eligible.filter(
    (scan) => !projectById.has(scan.projectId),
  );
  const sourceCards = [
    {
      label: "Local scans",
      count: localScans.length,
      icon: HardDrive,
      tone: "mint",
    },
    {
      label: "GitHub scans",
      count: githubScans.length,
      icon: GitFork,
      tone: "blue",
    },
  ];
  const options = (rows: Scan[]) =>
    rows.map((scan) => (
      <option key={scan.id} value={scan.id}>
        {projectById.get(scan.projectId)?.name ?? "Project"} ·{" "}
        {formatDate(scan.createdAt)} · {scan.status}
      </option>
    ));
  return (
    <div className="space-y-4">
      {showSourceCounts && (
        <>
          <div className="grid grid-cols-2 gap-3">
            {sourceCards.map(({ label, count, icon: Icon, tone }) => (
              <div
                key={label}
                className="app-stat scan-source-stat flex items-center gap-3"
              >
                <span className="app-stat-icon shrink-0" data-tone={tone}>
                  <Icon size={20} strokeWidth={1.8} />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-medium text-slate-400">{label}</p>
                  <p className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">
                    {count.toLocaleString()}
                  </p>
                </div>
              </div>
            ))}
          </div>
          {eligible.length >= 200 && (
            <p className="text-xs text-slate-400">
              Counts reflect the recent scan history loaded in this list.
            </p>
          )}
          {otherScans.length > 0 && (
            <p className="text-xs text-slate-400">
              {otherScans.length} scans with source information unavailable.
            </p>
          )}
        </>
      )}
      <label className="block min-w-0 text-xs font-medium text-slate-400">
        {showSourceCounts ? "Select recorded scan" : "Scan"}
        <select
          className={field}
          disabled={!eligible.length}
          value={eligible.some((scan) => scan.id === selected) ? selected : ""}
          onChange={(event) => onSelect(event.target.value)}
        >
          <option value="" disabled>
            Choose a scan
          </option>
          {showSourceCounts ? (
            <>
              {localScans.length > 0 && (
                <optgroup label={`Local scans (${localScans.length})`}>
                  {options(localScans)}
                </optgroup>
              )}
              {githubScans.length > 0 && (
                <optgroup label={`GitHub scans (${githubScans.length})`}>
                  {options(githubScans)}
                </optgroup>
              )}
              {otherScans.length > 0 && (
                <optgroup label="Other scans">{options(otherScans)}</optgroup>
              )}
            </>
          ) : (
            options(eligible)
          )}
        </select>
      </label>
    </div>
  );
}

export function DeleteScanButton({
  scan,
  projectName,
  onDelete,
}: {
  scan: Scan;
  projectName: string;
  onDelete: (id: string) => Promise<void>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (open && !dialog.current?.open) dialog.current?.showModal();
  }, [open]);
  const disabled = isActive(scan);
  const close = () => {
    if (!busy) {
      dialog.current?.close();
      setOpen(false);
    }
  };
  return (
    <>
      <button
        type="button"
        className="app-button app-button-danger app-button-icon"
        disabled={disabled || busy}
        title={
          disabled
            ? "Cancel the scan and wait for it to finish first"
            : "Delete scan"
        }
        aria-label={`Delete scan ${scan.id.slice(0, 8)}`}
        onClick={() => {
          setError("");
          setOpen(true);
        }}
      >
        <Trash2 size={15} />
      </button>
      {open && (
        <dialog
          ref={dialog}
          className="m-auto w-[min(90vw,28rem)] rounded-xl border border-slate-700 bg-slate-900 p-6 text-slate-100 shadow-2xl backdrop:bg-black/70"
          aria-label="Delete scan confirmation"
          onCancel={(event) => {
            event.preventDefault();
            close();
          }}
        >
          <h2 className="text-lg font-semibold">Delete this scan?</h2>
          <p className="mt-2 text-sm text-slate-300">
            {projectName} · {formatDate(scan.createdAt)}
          </p>
          <p className="mt-3 text-xs leading-relaxed text-slate-400">
            The scan, its findings, report, AI assessments and linked feedback
            will be permanently deleted. Aggregate AI usage is retained for
            budget accounting.
          </p>
          <div className="mt-3">
            <ErrorNotice message={error} />
          </div>
          <div className="mt-5 flex justify-end gap-2">
            <button
              type="button"
              className={secondary}
              disabled={busy}
              onClick={close}
              autoFocus
            >
              Cancel
            </button>
            <button
              type="button"
              className="app-button app-button-danger-solid"
              disabled={busy}
              onClick={() => {
                setBusy(true);
                setError("");
                void onDelete(scan.id)
                  .then(() => {
                    dialog.current?.close();
                    setOpen(false);
                  })
                  .catch((reason) => {
                    setError(
                      reason instanceof Error
                        ? reason.message
                        : "Unable to delete scan",
                    );
                  })
                  .finally(() => setBusy(false));
              }}
            >
              {busy ? "Deleting…" : "Delete scan"}
            </button>
          </div>
        </dialog>
      )}
    </>
  );
}

export function HistoryTable({
  scans,
  projects,
  onSelect,
  onDelete,
  compact = false,
}: {
  scans: Scan[];
  projects: Project[];
  onSelect: (id: string) => void;
  onDelete?: (id: string) => Promise<void>;
  compact?: boolean;
}) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const rows = scans.filter(
    (scan) =>
      (status === "all" || scan.status === status) &&
      `${
        projects.find((project) => project.id === scan.projectId)?.name ?? ""
      } ${scan.sourceBranch ?? ""} ${scan.sourceRevision ?? ""} ${scan.labTargetUrl ?? ""}`
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  return (
    <>
      {!compact && (
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <label className="relative block min-w-52 flex-1">
            <Search
              className="absolute left-3 top-3 text-slate-500"
              size={16}
            />
            <input
              aria-label="Search scan history"
              className="app-field pl-9"
              placeholder="Search project, branch or commit…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <label className="text-xs text-slate-400">
            Status
            <select
              value={status}
              onChange={(event) => setStatus(event.target.value)}
              className={field}
            >
              <option value="all">All statuses</option>
              {["completed", "running", "queued", "failed", "cancelled"].map(
                (value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ),
              )}
            </select>
          </label>
        </div>
      )}
      {rows.length ? (
        <div className="app-table-wrap">
          <table className="app-table">
            <thead>
              <tr>
                <th>Asset / scan</th>
                <th>Status</th>
                {!compact && <th>Branch / commit</th>}
                <th>Created</th>
                <th className={onDelete ? "min-w-28" : undefined}>Details</th>
                {onDelete && (
                  <th className="scan-delete-column text-right">
                    <span className="sr-only">Delete scan</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, compact ? 6 : 200).map((scan) => (
                <tr key={scan.id}>
                  <td>
                    <p className="font-medium">
                      {projects.find((project) => project.id === scan.projectId)
                        ?.name ?? "Project"}
                    </p>
                    <p className="mt-1 font-mono text-[11px] text-slate-500">
                      {scan.id.slice(0, 8)} ·{" "}
                      {scannerNames[scan.mode] ?? "Static"}
                    </p>
                  </td>
                  <td>
                    <Badge value={scan.status} />
                  </td>
                  {!compact && (
                    <td className="text-xs text-slate-400">
                      {scan.labTargetUrl ?? scan.sourceBranch ?? "Local working tree"}
                      {scan.sourceRevision && (
                        <p className="mt-1 font-mono">
                          {scan.sourceRevision.slice(0, 10)}
                        </p>
                      )}
                    </td>
                  )}
                  <td className="whitespace-nowrap text-xs text-slate-400">
                    {formatDate(scan.createdAt)}
                  </td>
                  <td className={onDelete ? "min-w-28" : undefined}>
                    <button
                      className="flex items-center gap-1 text-xs font-medium text-teal-300"
                      onClick={() => onSelect(scan.id)}
                    >
                      Open <ArrowRight size={14} />
                    </button>
                  </td>
                  {onDelete && (
                    <td className="scan-delete-column text-right">
                      <DeleteScanButton
                        scan={scan}
                        projectName={
                          projects.find(
                            (project) => project.id === scan.projectId,
                          )?.name ?? "Project"
                        }
                        onDelete={onDelete}
                      />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState
          title={scans.length ? "No matching scans" : "No scans recorded"}
          description={
            scans.length
              ? "Adjust your search or status filter."
              : "Run an audit to populate your history."
          }
        />
      )}
    </>
  );
}
