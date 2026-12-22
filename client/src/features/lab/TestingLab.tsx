import { useState } from "react";
import {
  FlaskConical,
  Globe,
  Smartphone,
  Stethoscope,
  Crosshair,
  Network,
} from "lucide-react";
import { remoteZapUrlSchema, type LabScannerId } from "@appsec/shared";
import type { Project, Scanner } from "../../lib/audit";
import { auditApi } from "../../lib/audit";
import {
  Badge,
  EmptyState,
  ErrorNotice,
  field,
  Panel,
  primary,
  scannerNames,
} from "../../components/ui";

const modes = [
  {
    id: "zap-passive",
    icon: Globe,
    title: "Passive web test",
    description:
      "One GET request to an approved local or deployed web URL. ZAP analyzes the response without crawling or active attacks.",
  },
  {
    id: "zap-crawl",
    icon: Network,
    title: "Controlled crawling",
    description:
      "Follow literal links only to approved URLs, up to 10 pages and 3 link levels. No forms or redirects.",
  },
  {
    id: "zap-active",
    icon: Crosshair,
    title: "Limited active test",
    description:
      "One approved GET parameter, reflected XSS rule only, low attack strength, one thread and a monitored request limit.",
  },
  {
    id: "expo-doctor",
    icon: Stethoscope,
    title: "Expo diagnostics",
    description:
      "Offline checks of the sanitized npm manifest inside a restricted container. Results are diagnostic checks.",
  },
  {
    id: "mobsf-static",
    icon: Smartphone,
    title: "Mobile artifact analysis",
    description:
      "Static analysis of the approved APK or IPA using a dedicated local MobSF instance.",
  },
  {
    id: "mobsf-dynamic",
    icon: Smartphone,
    title: "Android runtime test",
    description:
      "Install the hash-approved APK and launch one approved activity in a disposable isolated emulator. Capture redacted runtime counts.",
  },
] as const;

export function TestingLab({
  projects,
  scanners,
  onStart,
}: {
  projects: Project[];
  scanners: Scanner[];
  onStart: (id: string) => void;
}) {
  const [mode, setMode] = useState<LabScannerId>("zap-passive");
  const [projectId, setProjectId] = useState("");
  const [remoteTarget, setRemoteTarget] = useState(false);
  const [remoteUrl, setRemoteUrl] = useState("");
  const [consent, setConsent] = useState(false);
  const [activeConsent, setActiveConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const needsActiveConsent = mode === "zap-active" || mode === "mobsf-dynamic";
  const isZap =
    mode === "zap-passive" || mode === "zap-crawl" || mode === "zap-active";
  const localProjects = projects.filter(
    (project) => project.sourceType === "local",
  );
  const eligible = localProjects.filter((project) =>
    mode === "zap-passive"
      ? project.lab?.zapUrl
      : mode === "zap-crawl"
        ? project.lab?.zapCrawlUrls?.length
        : mode === "zap-active"
          ? project.lab?.zapActiveUrl
          : mode === "mobsf-dynamic"
            ? project.lab?.dynamicAndroid && project.lab.artifact
            : mode === "mobsf-static"
              ? project.lab?.artifact
              : project.lab?.expo,
  );
  const eligibleIds = new Set(eligible.map((project) => project.id));
  const remote = mode === "zap-passive" && remoteTarget;
  const parsedUrl = remoteZapUrlSchema.safeParse(remoteUrl);
  const options = remote ? projects : isZap ? localProjects : eligible;
  const project =
    options.find((item) => item.id === projectId) ??
    (isZap ? undefined : options[0]);
  const approved =
    !!project && (remote ? parsedUrl.success : eligibleIds.has(project.id));
  const scopeField =
    mode === "zap-crawl"
      ? "zapUrl and zapCrawlUrls"
      : mode === "zap-active"
        ? "zapUrl, zapActiveUrl and zapActiveIsolated"
        : "zapUrl";
  const scanner = scanners.find((item) => item.id === mode);
  const target = remote
    ? parsedUrl.success
      ? parsedUrl.data
      : undefined
    : mode === "zap-passive"
      ? project?.lab?.zapUrl
      : mode === "zap-crawl"
        ? project?.lab?.zapUrl
        : mode === "zap-active"
          ? project?.lab?.zapActiveUrl
          : mode === "mobsf-static" || mode === "mobsf-dynamic"
            ? project?.lab?.artifact
            : project?.sourceReference;
  return (
    <div className="space-y-5">
      <div className="grid gap-3 lg:grid-cols-3 xl:grid-cols-5">
        {modes.map(({ id, icon: Icon, title, description }) => {
          const state = scanners.find((item) => item.id === id);
          return (
            <button
              key={id}
              type="button"
              className={`app-stat text-left ${
                mode === id ? "ring-1 ring-teal-400" : ""
              }`}
              aria-pressed={mode === id}
              onClick={() => {
                setMode(id);
                if (id !== "zap-passive") setRemoteTarget(false);
                setConsent(false);
                setActiveConsent(false);
                setError("");
                if (!isZap || !id.startsWith("zap-")) setProjectId("");
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <Icon size={22} className="text-teal-300" />
                <Badge value={state?.available ? "available" : "unavailable"} />
              </div>
              <p className="mt-4 font-semibold">{scannerNames[id]}</p>
              <p className="mt-1 text-sm text-slate-300">{title}</p>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">
                {description}
              </p>
            </button>
          );
        })}
      </div>
      <Panel
        title="Authorize isolated test"
        description="Select an asset and review its approved test scope before launching."
      >
        {!scanner?.available && (
          <ErrorNotice
            message={
              scanner?.reason ??
              "Scanner unavailable. Configure the isolated tool in the server environment."
            }
          />
        )}
        {mode === "zap-passive" && (
          <label className="mt-4 block text-sm">
            Target type
            <select
              className={field}
              disabled={busy}
              value={remote ? "remote" : "local"}
              onChange={(event) => {
                setRemoteTarget(event.target.value === "remote");
                setConsent(false);
                setActiveConsent(false);
                setError("");
              }}
            >
              <option value="local">Isolated local URL</option>
              <option value="remote">Deployed website (HTTPS)</option>
            </select>
          </label>
        )}
        {options.length === 0 ? (
          <EmptyState
            title={
              remote
                ? "No registered assets"
                : isZap
                  ? "No local assets registered"
                  : "No approved targets for this test"
            }
            description="Register a local asset and configure its exact root and test target in APPSEC_LAB_TARGETS, then restart the API."
          />
        ) : (
          <div className="mt-4 space-y-4">
            <label className="block text-sm">
              Asset
              <select
                className={field}
                value={project?.id ?? ""}
                disabled={busy}
                onChange={(event) => {
                  setProjectId(event.target.value);
                  setConsent(false);
                  setActiveConsent(false);
                  setError("");
                }}
              >
                {isZap && (
                  <option value="">
                    {remote ? "Select an asset" : "Select a local asset"}
                  </option>
                )}
                {options.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                    {isZap && !remote && !eligibleIds.has(item.id)
                      ? " · Configuration required"
                      : ""}
                  </option>
                ))}
              </select>
            </label>
            {remote && (
              <label className="block text-sm">
                Authorized public HTTPS URL
                <input
                  className={field}
                  type="url"
                  maxLength={512}
                  placeholder="https://your-deployed-app.example.com/"
                  value={remoteUrl}
                  disabled={busy}
                  onChange={(event) => {
                    setRemoteUrl(event.target.value);
                    setConsent(false);
                    setError("");
                  }}
                />
                <span className="mt-1 block text-xs text-slate-400">
                  One HTTPS GET, no redirects, login credentials, query strings,
                  crawling or active attacks. ZAP analyzes the captured response
                  in its isolated lab.
                </span>
                {remoteUrl && !parsedUrl.success && (
                  <span className="mt-1 block text-xs text-amber-300">
                    Enter a public HTTPS URL without a port, credentials, query
                    string or fragment.
                  </span>
                )}
              </label>
            )}
            {!project ? (
              <p className="text-sm text-slate-400">
                {remote
                  ? "Choose an asset for the report."
                  : "Choose a local asset to check its ZAP configuration."}
              </p>
            ) : !approved && !remote ? (
              <div
                role="status"
                className="rounded-lg border border-amber-700/60 bg-amber-950/20 p-4 text-sm"
              >
                <p className="font-semibold text-amber-200">
                  ZAP configuration required
                </p>
                <p className="mt-2 text-slate-300">
                  Configure this asset in the private server .env file. Use its
                  exact approved directory and the URL of its running disposable
                  test instance, reachable from the isolated ZAP service.
                </p>
                <dl className="mt-3 space-y-2 text-xs">
                  <div>
                    <dt className="text-slate-400">
                      APPSEC_LAB_TARGETS · projectRoot
                    </dt>
                    <dd className="mt-1 break-all font-mono text-slate-200">
                      {project.sourceReference}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">
                      Required fields for this mode
                    </dt>
                    <dd className="mt-1 font-mono text-slate-200">
                      {scopeField}
                    </dd>
                  </div>
                </dl>
                <p className="mt-3 text-xs text-slate-400">
                  Retain existing lab entries, configure the exact endpoint and
                  restart the API. Launch becomes available when the selected
                  target is authorized.
                </p>
              </div>
            ) : (
              <>
                <div className="rounded-lg border border-slate-700 p-3">
                  <p className="app-kicker">Approved scope</p>
                  <p className="mt-2 break-all text-sm">
                    {target ?? "Enter a valid HTTPS URL"}
                  </p>
                  {mode === "zap-crawl" && (
                    <ul className="mt-2 space-y-1 text-xs text-slate-400">
                      {project?.lab?.zapCrawlUrls?.map((url) => (
                        <li className="break-all" key={url}>
                          {url}
                        </li>
                      ))}
                    </ul>
                  )}
                  {mode === "mobsf-dynamic" && (
                    <p className="mt-2 text-xs text-amber-300">
                      Approved package:{" "}
                      {project?.lab?.dynamicAndroid?.packageName}. Activity:{" "}
                      {project?.lab?.dynamicAndroid?.activity}. Requires a
                      disposable isolated Android emulator.
                    </p>
                  )}
                  {mode === "mobsf-dynamic" && (
                    <p className="mt-2 break-all text-xs text-slate-400">
                      SHA-256: {project?.lab?.dynamicAndroid?.sha256}
                    </p>
                  )}
                  {mode === "zap-active" && (
                    <p className="mt-2 text-xs text-amber-300">
                      Rule 40012 (reflected XSS), LOW strength, GET query only.
                      One thread, 55-second monitored limit and up to 100
                      recorded HTTP requests. Dedicated egress-isolated service
                      required.
                    </p>
                  )}
                </div>
                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={consent}
                    disabled={busy || !approved}
                    onChange={(event) => setConsent(event.target.checked)}
                  />{" "}
                  {remote
                    ? "I own this exact deployed website or have explicit permission to test it. I authorize one public HTTPS GET and passive analysis in the isolated ZAP lab."
                    : "I authorize this exact test on my isolated test environment. I understand the selected tool's scope and have prepared its dedicated lab."}
                </label>
                {needsActiveConsent && (
                  <label className="flex items-start gap-2 rounded-lg border border-amber-700/60 bg-amber-950/20 p-3 text-sm text-amber-200">
                    <input
                      className="mt-1"
                      type="checkbox"
                      checked={activeConsent}
                      disabled={busy}
                      onChange={(event) =>
                        setActiveConsent(event.target.checked)
                      }
                    />
                    {mode === "mobsf-dynamic"
                      ? "I explicitly authorize installation and execution of this exact APK on the dedicated disposable Android emulator."
                      : "I explicitly authorize active reflected-XSS test requests to this exact disposable GET endpoint."}
                  </label>
                )}
                <ErrorNotice message={error} />
                <button
                  className={primary}
                  disabled={
                    !scanner?.available ||
                    !project ||
                    !approved ||
                    !consent ||
                    (needsActiveConsent && !activeConsent) ||
                    busy
                  }
                  onClick={() => {
                    if (
                      !project ||
                      !approved ||
                      !consent ||
                      !scanner?.available ||
                      busy ||
                      (needsActiveConsent && !activeConsent)
                    )
                      return;
                    setBusy(true);
                    setError("");
                    void auditApi
                      .start(
                        project.id,
                        [mode],
                        remote,
                        false,
                        undefined,
                        true,
                        needsActiveConsent && activeConsent,
                        remote && parsedUrl.success
                          ? { url: parsedUrl.data, authorized: true }
                          : undefined,
                      )
                      .then((result) => {
                        setConsent(false);
                        setActiveConsent(false);
                        onStart(result.id);
                      })
                      .catch((reason) =>
                        setError(
                          reason instanceof Error
                            ? reason.message
                            : "Lab test could not start",
                        ),
                      )
                      .finally(() => setBusy(false));
                  }}
                >
                  <FlaskConical size={16} />{" "}
                  {busy
                    ? "Starting…"
                    : remote
                      ? "Launch passive web test"
                      : "Launch isolated test"}
                </button>
              </>
            )}
          </div>
        )}
        <p className="mt-4 text-xs text-slate-400">
          Use disposable environments. If a local service test is cancelled or
          interrupted, stop and reset the dedicated service before the next
          test.
        </p>
      </Panel>
    </div>
  );
}
