import type { ReactNode } from "react";
import { AlertCircle, Inbox, LoaderCircle } from "lucide-react";

export const field = "app-field";
export const primary = "app-button app-button-primary";
export const secondary = "app-button app-button-secondary";
export const danger = "app-button app-button-danger";

export function Panel({
  title,
  description,
  action,
  children,
  className = "",
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`app-panel ${className}`}>
      {(title || action) && (
        <header className="app-panel-header mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            {title && (
              <h2 className="app-panel-title">
                {title}
              </h2>
            )}
            {description && (
              <p className="app-panel-description">
                {description}
              </p>
            )}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}
export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex min-h-40 flex-col items-center justify-center gap-3 py-8 text-center">
      <div className="rounded-xl border border-slate-700 bg-slate-900/80 p-3 text-teal-300">
        <Inbox size={22} />
      </div>
      <p className="font-medium text-slate-200">{title}</p>
      {description && (
        <p className="max-w-md text-sm text-slate-400">{description}</p>
      )}
      {action}
    </div>
  );
}
export function Loading({ label = "Loading data…" }: { label?: string }) {
  return (
    <p
      role="status"
      className="flex items-center gap-2 py-5 text-sm text-slate-400"
    >
      <LoaderCircle className="animate-spin" size={17} />
      {label}
    </p>
  );
}
export function ErrorNotice({ message }: { message?: string }) {
  if (!message) return null;
  return (
    <p
      role="alert"
      className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-950/25 p-3 text-sm text-red-200"
    >
      <AlertCircle className="mt-0.5 shrink-0" size={16} />
      {message}
    </p>
  );
}
const statusClass: Record<string, string> = {
  passed: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  unevaluated: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  pending: "border-blue-500/25 bg-blue-500/10 text-blue-300",
  completed: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  running: "border-cyan-500/25 bg-cyan-500/10 text-cyan-300",
  queued: "border-blue-500/25 bg-blue-500/10 text-blue-300",
  failed: "border-red-500/25 bg-red-500/10 text-red-300",
  cancelled: "border-slate-500/25 bg-slate-500/10 text-slate-300",
  skipped: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  enabled: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  paused: "border-slate-500/25 bg-slate-500/10 text-slate-300",
  partial: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  read: "border-slate-500/25 bg-slate-500/10 text-slate-300",
  open: "border-orange-500/25 bg-orange-500/10 text-orange-300",
  available: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  unavailable: "border-slate-500/25 bg-slate-500/10 text-slate-300",
  overdue: "border-red-500/30 bg-red-500/10 text-red-300",
  reappeared: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  observed: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  not_observed: "border-teal-500/25 bg-teal-500/10 text-teal-300",
  inconclusive: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  in_progress: "border-cyan-500/25 bg-cyan-500/10 text-cyan-300",
  resolved: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  accepted_risk: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  confirmed: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  false_positive: "border-sky-500/25 bg-sky-500/10 text-sky-300",
  unreviewed: "border-slate-500/25 bg-slate-500/10 text-slate-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  low: "border-sky-500/30 bg-sky-500/10 text-sky-300",
};
export function Badge({ value }: { value: string }) {
  return (
    <span
      className={`inline-flex w-fit shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium capitalize leading-none ${statusClass[value] ?? "border-slate-700 text-slate-400"}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {value.replaceAll("_", " ")}
    </span>
  );
}
export const formatDate = (date: string) =>
  new Date(date).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
export const scannerNames: Record<string, string> = {
  "npm-audit": "npm audit",
  "osv-scanner": "OSV-Scanner",
  semgrep: "Semgrep",
  gitleaks: "Gitleaks",
  "trivy-config": "Trivy Config",
  "zap-passive": "OWASP ZAP",
  "zap-crawl": "ZAP Crawl",
  "zap-active": "ZAP Active",
  "expo-doctor": "Expo Doctor",
  "mobsf-static": "MobSF",
  "mobsf-dynamic": "MobSF Dynamic",
};
export const scannerDescriptions: Record<string, string> = {
  "npm-audit": "Known vulnerabilities in npm dependencies",
  "osv-scanner": "OSV advisory matching for locked npm dependencies",
  semgrep: "Static analysis of JavaScript and TypeScript",
  gitleaks: "Secret detection with redacted evidence",
  "zap-passive": "Passive analysis of one authorized local test URL",
  "zap-crawl": "Bounded crawl of explicitly approved local pages",
  "zap-active": "Restricted active reflected-XSS check on an approved GET parameter",
  "expo-doctor": "Restricted offline Expo manifest diagnostics",
  "mobsf-static":
    "Static APK / IPA analysis in an isolated local MobSF service",
  "mobsf-dynamic": "Execute one approved Android activity in a dedicated isolated emulator",
  "trivy-config":
    "Dockerfile, Kubernetes, CloudFormation and Azure ARM static checks",
};
