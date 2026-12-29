import { useEffect, useState } from "react";
import {
  BookOpen,
  Database,
  Globe,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { HealthResponse } from "@appsec/shared";
import type { Workspace } from "../../app/useWorkspace";
import { aiApi } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  Loading,
  Panel,
  scannerDescriptions,
  scannerNames,
  secondary,
} from "../../components/ui";

export function DiscoveryPage({
  workspace,
  onRefresh,
}: {
  workspace: Workspace;
  onRefresh: () => void;
}) {
  return (
    <div className="space-y-5">
      <Panel
        title="Scanner discovery"
        description="Detect installed command-line tools and verify their approved versions."
        action={
          <button className={secondary} onClick={onRefresh}>
            <RefreshCw size={15} /> Check availability
          </button>
        }
      >
        <ErrorNotice message={workspace.scannerError} />
        {workspace.scannerLoading && !workspace.scanners.length ? (
          <Loading label="Checking local scanner versions…" />
        ) : !workspace.scanners.length ? (
          <EmptyState title="No scanner data available" />
        ) : (
          <div className="app-table-wrap">
            <table className="app-table">
              <thead>
                <tr>
                  <th>Scanner</th>
                  <th>Version</th>
                  <th>Availability</th>
                  <th>Access</th>
                </tr>
              </thead>
              <tbody>
                {workspace.scanners.map((scanner) => (
                  <tr key={scanner.id}>
                    <td>
                      <p className="font-medium">
                        {scannerNames[scanner.id] ?? scanner.id}
                      </p>
                      <p className="mt-1 text-xs text-slate-400">
                        {scanner.reason ?? scannerDescriptions[scanner.id]}
                      </p>
                    </td>
                    <td className="font-mono text-xs">
                      {scanner.version ?? "—"}
                    </td>
                    <td>
                      <Badge
                        value={scanner.available ? "available" : "unavailable"}
                      />
                    </td>
                    <td className="text-xs text-slate-400">
                      {scanner.networkRequired
                        ? "Explicit network consent"
                        : "Local analysis"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel
        title="Source inventory"
        description="Discovery is limited to the authorized source inventory and installed tools. It does not discover external hosts."
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="app-stat">
            <p className="app-kicker">Local directories</p>
            <p className="mt-2 text-2xl font-semibold">
              {
                workspace.projects.filter(
                  (project) => project.sourceType === "local",
                ).length
              }
            </p>
          </div>
          <div className="app-stat">
            <p className="app-kicker">Authorized GitHub assets</p>
            <p className="mt-2 text-2xl font-semibold">
              {
                workspace.projects.filter(
                  (project) => project.sourceType === "github",
                ).length
              }
            </p>
          </div>
        </div>
      </Panel>
    </div>
  );
}

export function ConfigurationsPage({
  workspace,
  onDiscovery,
}: {
  workspace: Workspace;
  onDiscovery: () => void;
}) {
  return (
    <div className="space-y-5">
      <Panel
        title="Scanner configuration"
        description="The backend owns executable paths, pinned versions, timeouts and allowed arguments."
        action={
          <button className={secondary} onClick={onDiscovery}>
            Inspect scanners
          </button>
        }
      >
        <div className="grid gap-3 md:grid-cols-2">
          {workspace.scanners.map((scanner) => (
            <div
              key={scanner.id}
              className="rounded-lg border border-slate-700 p-4"
            >
              <div className="flex justify-between gap-2">
                <h3 className="font-semibold">
                  {scannerNames[scanner.id] ?? scanner.id}
                </h3>
                <Badge
                  value={scanner.available ? "available" : "unavailable"}
                />
              </div>
              <p className="mt-2 text-xs text-slate-400">
                {scannerDescriptions[scanner.id]}
              </p>
              <p className="mt-3 text-xs">
                Version: {scanner.version ?? "unavailable"}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                {scanner.reason ??
                  (scanner.networkRequired
                    ? "Requires per-scan permission to contact vulnerability service."
                    : "Runs on an isolated local snapshot.")}
              </p>
            </div>
          ))}
        </div>
        {!workspace.scanners.length && (
          <EmptyState title="Scanner configuration unavailable" />
        )}
      </Panel>
      <Panel title="Authorization and execution policy">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="flex items-start gap-3 rounded-lg border border-slate-700 p-4">
            <ShieldCheck size={21} className="shrink-0 text-teal-300" />
            <div>
              <h3 className="text-sm font-semibold">Authorized sources</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Canonical directories and exact GitHub repository identifiers
                can be approved in Assets when APPSEC_ASSET_APPROVALS is enabled.
                Environment approvals remain controlled by the server.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-3 rounded-lg border border-slate-700 p-4">
            <Terminal size={21} className="shrink-0 text-teal-300" />
            <div>
              <h3 className="text-sm font-semibold">Read-only scanning</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Fixed CLI arguments, isolated temporary snapshots, resource
                limits and cleanup. Target code and lifecycle scripts are
                excluded.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-3 rounded-lg border border-slate-700 p-4">
            <Globe size={21} className="shrink-0 text-teal-300" />
            <div>
              <h3 className="text-sm font-semibold">Network consent</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                GitHub fetches and vulnerability lookups require explicit
                consent for each selected scan.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-3 rounded-lg border border-slate-700 p-4">
            <LockKeyhole size={21} className="shrink-0 text-teal-300" />
            <div>
              <h3 className="text-sm font-semibold">Secret handling</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Normalized scanner evidence is redacted. Credentials are
                configured on the backend, outside the browser.
              </p>
            </div>
          </div>
        </div>
      </Panel>
      <Panel title="Configuration changes">
        <p className="text-sm leading-relaxed text-slate-400">
          Edit the application's private server-side <code>.env</code> file,
          then restart the API for changes to take effect. Refer to the project
          README and <code>.env.example</code> for supported variables.
        </p>
      </Panel>
    </div>
  );
}

export function SettingsPage({
  health,
  failed,
  onRefresh,
}: {
  health: HealthResponse["data"] | null;
  failed: boolean;
  onRefresh: () => void;
}) {
  const [settings, setSettings] = useState<Awaited<
    ReturnType<typeof aiApi.settings>
  > | null>(null);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let disposed = false;
    aiApi
      .settings()
      .then((value) => {
        if (!disposed) {
          setSettings(value);
          setError("");
        }
      })
      .catch((reason) => {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "Settings unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [refresh]);
  return (
    <div className="space-y-5">
      <Panel
        title="Local workspace"
        description="Service and database connectivity."
        action={
          <button
            className={secondary}
            onClick={() => {
              onRefresh();
              setRefresh((value) => value + 1);
            }}
          >
            <RefreshCw size={15} /> Refresh
          </button>
        }
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="app-stat">
            <p className="flex items-center gap-2 text-xs text-slate-400">
              <Globe size={16} /> Local API
            </p>
            <p className="mt-3">
              <Badge
                value={
                  failed ? "unavailable" : health ? "available" : "checking"
                }
              />
            </p>
          </div>
          <div className="app-stat">
            <p className="flex items-center gap-2 text-xs text-slate-400">
              <Database size={16} /> SQLite database
            </p>
            <p className="mt-3">
              <Badge
                value={
                  health?.database === "connected"
                    ? "available"
                    : failed || health
                      ? "unavailable"
                      : "checking"
                }
              />
            </p>
          </div>
        </div>
      </Panel>
      <Panel
        title="AI providers & budgets"
        description="Optional providers are configured server-side; approvals are managed per request."
      >
        <ErrorNotice message={error} />
        {settings ? (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              {settings.providers.map((provider) => (
                <div className="app-stat" key={provider.id}>
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-semibold capitalize">{provider.id}</p>
                    <Badge
                      value={provider.available ? "available" : "unavailable"}
                    />
                  </div>
                  <p className="mt-2 text-sm text-slate-400">
                    {provider.model ?? "Not configured"} ·{" "}
                    {provider.external ? "Cloud" : "Local"}
                  </p>
                  {provider.reason && <p className="mt-2 text-xs text-slate-400">{provider.reason}</p>}
                </div>
              ))}
            </div>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {[
                ["Per-scan tokens", settings.perScanTokens.toLocaleString()],
                ["Daily tokens", settings.dailyTokens.toLocaleString()],
                ["Output per call", settings.maxOutputTokens.toLocaleString()],
                [
                  "Daily estimated cost",
                  `$${(settings.dailyCostMicros / 1e6).toFixed(2)}`,
                ],
              ].map(([label, value]) => (
                <div key={label} className="app-stat">
                  <p className="app-kicker">{label}</p>
                  <p className="mt-2 text-xl font-semibold">{value}</p>
                </div>
              ))}
            </div>
          </div>
        ) : (
          !error && <Loading />
        )}
        <p className="mt-4 text-xs leading-relaxed text-slate-400">
          Provider credentials, limits and model selections are maintained in
          the private server .env file. Paid and cloud usage requires explicit
          approval before dispatch.
        </p>
      </Panel>
      <Panel title="Workspace documentation">
        <p className="flex items-center gap-3 text-sm text-slate-400">
          <BookOpen size={20} className="text-teal-300" /> Refer to README.md
          for local setup, authorization, AI provider configuration and
          reporting.
        </p>
      </Panel>
    </div>
  );
}
