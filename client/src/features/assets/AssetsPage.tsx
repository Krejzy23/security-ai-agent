import { Dependencies } from "./Dependencies";
import { useEffect, useState } from "react";
import { ArrowRight, FolderOpen, GitFork, Plus, Search } from "lucide-react";
import { auditApi } from "../../lib/audit";
import type { AssetPreview, Project } from "../../lib/audit";
import {
  EmptyState,
  ErrorNotice,
  field,
  Panel,
  primary,
  secondary,
} from "../../components/ui";

export function AssetsPage({
  onOpen, onPlan,
  projects,
  onRegistered,
  onScan,
}: {
  onOpen: (scanId: string, findingId: string) => void;
  onPlan: (projectId: string) => void;
  projects: Project[];
  onRegistered: () => void;
  onScan: (projectId: string) => void;
}) {
  const [assetId, setAssetId] = useState("");
  const activeAsset = projects.find(project => project.id === assetId);
  const [formOpen, setFormOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<"local" | "github">("local");
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [branch, setBranch] = useState("main");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [enabled, setEnabled] = useState<boolean>();
  const [preview, setPreview] = useState<AssetPreview>();
  const [revoking, setRevoking] = useState<Project>();
  useEffect(() => {
    let current = true;
    auditApi.approvalSettings().then(result => {
      if (current) setEnabled(result.enabled);
    }).catch(() => {
      if (current) setError("Could not load approval settings. Refresh Assets.");
    });
    return () => { current = false; };
  }, []);
  function clearReview() {
    setAuthorized(false);
    setPreview(undefined);
    setError("");
  }
  async function review() {
    setBusy(true);
    clearReview();
    try {
      setPreview(await auditApi.preview(source === "github"
        ? { name, sourceType: "github", repository: path, branch }
        : { name, sourceType: "local", path }));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Cannot review asset");
    } finally { setBusy(false); }
  }
  async function revoke(project: Project) {
    setBusy(true);
    setError("");
    try {
      await auditApi.revoke(project.id);
      setRevoking(undefined);
      onRegistered();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Cannot revoke approval");
    } finally { setBusy(false); }
  }
  const matches = projects.filter((project) =>
    `${project.name} ${project.sourceReference}`
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-3">
        {[
          ["Total assets", projects.length],
          [
            "Local directories",
            projects.filter((p) => p.sourceType === "local").length,
          ],
          [
            "GitHub repositories",
            projects.filter((p) => p.sourceType === "github").length,
          ],
        ].map(([label, count]) => (
          <div key={label} className="app-stat">
            <p className="app-kicker">{label}</p>
            <p className="mt-2 text-3xl font-semibold">{count}</p>
          </div>
        ))}
      </div>
      {activeAsset && (
        <Dependencies key={assetId} project={activeAsset} onOpen={onOpen} onPlan={onPlan}
          onClose={()=>setAssetId("")} onScan={onScan}/>
      )}
      <Panel
        title="Assets"
        description={enabled ? "Review each target before granting access. Revoking preserves scan history." : "Server allowlists apply. Set APPSEC_ASSET_APPROVALS=true in .env and restart to enable browser approvals."}
        action={
          <button
            className={primary}
            disabled={busy || enabled === undefined}
            onClick={() => {
              clearReview();
              setRevoking(undefined);
              setFormOpen(!formOpen);
            }}
          >
            <Plus size={16} /> {formOpen ? "Close form" : "Add asset"}
          </button>
        }
      >
        <ErrorNotice message={error} />
        {revoking && (
          <div className="mb-4 space-y-3 rounded-lg border border-rose-800 p-4" role="alert">
            <p className="break-all">Revoke access to <strong>{revoking.name}</strong> · {revoking.sourceReference}{revoking.defaultBranch && " @ " + revoking.defaultBranch}?</p>
            <p className="text-sm">This cancels queued scans, requests cancellation of running scans and pauses scheduled checks. Past results remain available.</p>
            <button type="button" className={secondary} disabled={busy} onClick={() => setRevoking(undefined)}>Cancel</button>{" "}
            <button type="button" className={primary} disabled={busy} onClick={() => void revoke(revoking)}>Confirm revocation</button>
          </div>
        )}
        {formOpen && (
          <form
            className="mb-5 space-y-4 rounded-lg border border-slate-700 bg-[#101824] p-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (busy) return;
              if (enabled && !preview) {
                void review();
                return;
              }
              if (!authorized) return;
              setBusy(true);
              setError("");
              void (
                preview ? auditApi.approve(preview) : source === "github"
                  ? auditApi.registerGitHub(name, path, branch)
                  : auditApi.register(name, path)
              )
                .then(() => {
                  setName("");
                  setPath("");
                  setBranch("main");
                  clearReview();
                  setFormOpen(false);
                  onRegistered();
                })
                .catch((reason) => {
                  clearReview();
                  setError(
                    reason instanceof Error
                      ? reason.message
                      : "Asset registration failed",
                  );
                })
                .finally(() => setBusy(false));
            }}
          >
            <fieldset disabled={busy || !!preview} onChange={clearReview} className="grid gap-4 sm:grid-cols-2">
              <label className="block text-sm">
                Asset name
                <input
                  required
                  maxLength={100}
                  className={field}
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="My application"
                />
              </label>
              <label className="block text-sm">
                Source type
                <select
                  className={field}
                  value={source}
                  onChange={(event) => {
                    setSource(
                      event.target.value === "github" ? "github" : "local",
                    );
                    setAuthorized(false);
                    setPath("");
                  }}
                >
                  <option value="local">Local directory</option>
                  <option value="github">GitHub repository</option>
                </select>
              </label>
              <label className="block text-sm sm:col-span-2">
                {source === "local"
                  ? "Absolute project directory"
                  : "GitHub repository"}
                <input
                  required
                  className={field}
                  value={path}
                  onChange={(event) => setPath(event.target.value)}
                  placeholder={
                    source === "local" ? "/Users/…/project" : enabled ? "https://github.com/owner/repository" : "owner/repository"
                  }
                />
              </label>
              {source === "github" && (
                <label className="block text-sm">
                  Default branch
                  <input
                    required
                    className={field}
                    value={branch}
                    onChange={(event) => setBranch(event.target.value)}
                  />
                </label>
              )}
            </fieldset>
            {preview && (
              <div className="space-y-2 rounded-lg border border-teal-800 p-3 text-sm">
                <p>{preview.existingId ? "Restore access" : "Review asset"} · {preview.target.name}</p>
                <p className="break-all font-mono text-teal-300" dir="ltr">
                  {preview.target.sourceType === "github"
                    ? "https://github.com/" + preview.target.repository + " @ " + preview.target.branch
                    : preview.target.path}
                </p>
                <p>{preview.environment ? "Already approved in .env." :
                  preview.target.sourceType === "github" ? "Only this branch will be approved. Repository access is checked during the scan." :
                  "Approval covers this directory and its contents."}</p>
                <button type="button" className={secondary} disabled={busy} onClick={clearReview}>Edit target</button>
              </div>
            )}
            {!enabled && <p className="text-xs text-slate-400">
              Add this source to{" "}
              {source === "local"
                ? "APPROVED_PROJECT_ROOTS"
                : "APPROVED_GITHUB_REPOS"}{" "}
              in the server configuration before registering.
            </p>}
            {enabled && !preview ? (
              <button className={primary} disabled={busy}>{busy ? "Checking…" : "Review target"}</button>
            ) : <>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(event) => setAuthorized(event.target.checked)}
              />{" "}
              I own this project or have explicit permission to audit it.
            </label>
            <button className={primary} disabled={!authorized || busy}>
              {busy ? "Saving…" : preview?.existingId ? "Restore approval" : preview && !preview.environment ? "Approve & register" : "Register asset"}
            </button>
            </>}
          </form>
        )}
        <label className="relative mb-4 block max-w-sm">
          <Search size={16} className="absolute left-3 top-3 text-slate-500" />
          <input
            aria-label="Search assets"
            className="app-field pl-9"
            placeholder="Search assets…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </label>
        {matches.length === 0 ? (
          <EmptyState
            title={
              projects.length ? "No matching assets" : "No registered assets"
            }
            description={
              projects.length
                ? "Try another search."
                : "Register an authorized local project or GitHub repository to get started."
            }
            action={
              !projects.length &&
              enabled !== undefined && !formOpen && (
                <button className={secondary} disabled={enabled === undefined || busy} onClick={() => setFormOpen(true)}>
                  Add your first asset
                </button>
              )
            }
          />
        ) : (
          <div className="app-table-wrap">
            <table className="app-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Source</th>
                  <th>Default branch</th>
                  <th>Approval</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {matches.map((project) => (
                  <tr key={project.id}>
                    <td>
                      <div className="flex items-center gap-3">
                        <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-slate-700 bg-slate-800/60 text-slate-300">
                          {project.sourceType === "github" ? (
                            <GitFork size={18} />
                          ) : (
                            <FolderOpen size={18} />
                          )}
                        </span>
                        <div>
                          <p className="font-medium">{project.name}</p>
                          <p className="max-w-80 break-all text-xs text-slate-400">
                            {project.sourceReference}
                          </p>
                        </div>
                      </div>
                    </td>
                    <td className="capitalize text-slate-400">
                      {project.sourceType}
                    </td>
                    <td className="font-mono text-xs text-slate-400">
                      {project.defaultBranch ?? "—"}
                    </td>
                    <td>
                      {project.approval === "environment" ? "Managed by .env" :
                        project.approval === "browser" ? "Browser" : "Inactive"}
                    </td>
                    <td>
                      <button className={secondary} onClick={()=>{
                        setAssetId(project.id);
                        requestAnimationFrame(()=>document.getElementById("asset-dependencies")?.scrollIntoView({block:"start"}));
                      }}>Dependencies</button>
                      {project.approval !== "revoked" && <button
                        className={secondary}
                        onClick={() => onScan(project.id)}
                      >
                        New scan <ArrowRight size={14} />
                      </button>}
                      {enabled && project.approval === "browser" && (
                        <button className={secondary} disabled={busy} onClick={() => {
                          clearReview();
                          setFormOpen(false);
                          setRevoking(project);
                          window.scrollTo({ top: 0 });
                        }}>Revoke</button>
                      )}
                      {enabled && project.approval === "revoked" && (
                        <button className={secondary} disabled={busy} onClick={() => {
                          clearReview();
                          setRevoking(undefined);
                          setSource(project.sourceType);
                          setName(project.name);
                          setPath(project.sourceReference);
                          setBranch(project.defaultBranch ?? "main");
                          setFormOpen(true);
                          window.scrollTo({ top: 0 });
                        }}>Review access</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
