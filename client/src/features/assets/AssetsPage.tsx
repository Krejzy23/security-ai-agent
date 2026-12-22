import { useState } from "react";
import { ArrowRight, FolderOpen, Github, Plus, Search } from "lucide-react";
import { auditApi } from "../../lib/audit";
import type { Project } from "../../lib/audit";
import {
  EmptyState,
  ErrorNotice,
  field,
  Panel,
  primary,
  secondary,
} from "../../components/ui";

export function AssetsPage({
  projects,
  onRegistered,
  onScan,
}: {
  projects: Project[];
  onRegistered: () => void;
  onScan: (projectId: string) => void;
}) {
  const [formOpen, setFormOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<"local" | "github">("local");
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [branch, setBranch] = useState("main");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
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
      <Panel
        title="Authorized assets"
        description="Only explicitly approved targets can be registered."
        action={
          <button
            className={primary}
            onClick={() => setFormOpen((value) => !value)}
          >
            <Plus size={16} /> {formOpen ? "Close form" : "Add asset"}
          </button>
        }
      >
        {formOpen && (
          <form
            className="mb-5 space-y-4 rounded-lg border border-slate-700 bg-[#101824] p-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!authorized || busy) return;
              setBusy(true);
              setError("");
              void (
                source === "github"
                  ? auditApi.registerGitHub(name, path, branch)
                  : auditApi.register(name, path)
              )
                .then(() => {
                  setName("");
                  setPath("");
                  setBranch("main");
                  setAuthorized(false);
                  setFormOpen(false);
                  onRegistered();
                })
                .catch((reason) =>
                  setError(
                    reason instanceof Error
                      ? reason.message
                      : "Asset registration failed",
                  ),
                )
                .finally(() => setBusy(false));
            }}
          >
            <ErrorNotice message={error} />
            <div className="grid gap-4 sm:grid-cols-2">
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
                  ? "Approved absolute directory"
                  : "Approved repository"}
                <input
                  required
                  className={field}
                  value={path}
                  onChange={(event) => setPath(event.target.value)}
                  placeholder={
                    source === "local" ? "/Users/…/project" : "owner/repository"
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
            </div>
            <p className="text-xs text-slate-400">
              Add this source to{" "}
              {source === "local"
                ? "APPROVED_PROJECT_ROOTS"
                : "APPROVED_GITHUB_REPOS"}{" "}
              in the server configuration before registering.
            </p>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(event) => setAuthorized(event.target.checked)}
              />{" "}
              I own this project or have explicit permission to audit it.
            </label>
            <button className={primary} disabled={!authorized || busy}>
              {busy ? "Registering…" : "Register asset"}
            </button>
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
              !formOpen && (
                <button className={secondary} onClick={() => setFormOpen(true)}>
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
                            <Github size={18} />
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
                      <button
                        className={secondary}
                        onClick={() => onScan(project.id)}
                      >
                        New scan <ArrowRight size={14} />
                      </button>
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
