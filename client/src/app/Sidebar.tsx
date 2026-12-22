import { useEffect, useState } from "react";
import {
  Activity,
  BookOpen,
  Bot,
  FlaskConical,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  FileText,
  FolderOpen,
  Gauge,
  GitBranch,
  History,
  ListPlus,
  ScanLine,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ListChecks,
  SlidersHorizontal,
  X,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { Page, RouteParams } from "./navigation";
import { routeHref } from "./navigation";

type Item = { page: Page; label: string; icon: LucideIcon; nested?: boolean };
const groups: { label: string; items: Item[] }[] = [
  {
    label: "Workspace",
    items: [
      { page: "dashboard", label: "Dashboard", icon: Gauge },
      { page: "assets", label: "Assets", icon: FolderOpen },
      { page: "discovery", label: "Discovery", icon: Crosshair },
    ],
  },
  {
    label: "Security",
    items: [
      { page: "scans", label: "Scans", icon: ScanLine },
      { page: "management", label: "Vulnerabilities", icon: ShieldAlert },
      { page: "lab", label: "Testing lab", icon: FlaskConical },
      { page: "reports", label: "Reports", icon: FileText },
      { page: "cve", label: "CVE monitor", icon: Activity },
    ],
  },
  {
    label: "DevSecOps",
    items: [
      { page: "policies", label: "Security policies", icon: ListChecks },
      { page: "gates", label: "Security gates", icon: ShieldCheck },
      { page: "githubActions", label: "GitHub Actions", icon: GitBranch },
    ],
  },
  {
    label: "Analysis",
    items: [
      { page: "ai", label: "AI assistant", icon: Bot },
      { page: "memory", label: "Knowledge base", icon: BookOpen },
      {
        page: "configurations",
        label: "Configurations",
        icon: SlidersHorizontal,
      },
    ],
  },
];
const scanChildren: Item[] = [
  { page: "newScan", label: "New scan", icon: ListPlus, nested: true },
  { page: "history", label: "History", icon: History, nested: true },
  {
    page: "vulnerabilities",
    label: "Scan findings",
    icon: ShieldAlert,
    nested: true,
  },
];
const inScanSection = (page: Page) =>
  page === "scans" || scanChildren.some((item) => item.page === page);
const scanPages: Page[] = [
  "scans",
  "vulnerabilities",
  "reports",
  "ai",
  "memory",
];

export function Sidebar({
  page,
  selectedScan,
  open,
  collapsed,
  onClose,
  onToggle,
  online,
}: {
  page: Page;
  selectedScan: string;
  open: boolean;
  collapsed: boolean;
  onClose: () => void;
  onToggle: () => void;
  online: boolean;
}) {
  const [scanExpanded, setScanExpanded] = useState(() => inScanSection(page));
  useEffect(() => {
    setScanExpanded(inScanSection(page));
  }, [page]);

  function itemLink(item: Item) {
    const Icon = item.icon;
    const params: RouteParams =
      scanPages.includes(item.page) && selectedScan
        ? { scanId: selectedScan }
        : {};
    return (
      <a
        key={item.page}
        href={routeHref(item.page, params)}
        onClick={() => {
          if (item.page === "scans") setScanExpanded(true);
          onClose();
        }}
        aria-current={page === item.page ? "page" : undefined}
        aria-label={item.label}
        title={collapsed ? item.label : undefined}
        className={`nav-link ${page === item.page ? "nav-active" : ""} ${
          item.nested ? "nav-nested" : ""
        }`}
      >
        <Icon size={18} strokeWidth={1.8} className="shrink-0" />
        <span className="nav-label">{item.label}</span>
        {page === item.page && <span className="nav-indicator" />}
      </a>
    );
  }
  function navigationItem(item: Item) {
    if (item.page !== "scans") return itemLink(item);
    return (
      <div key={item.page}>
        <div className="nav-scan-row">
          {itemLink(item)}
          <button
            type="button"
            className={`nav-disclosure ${
              inScanSection(page) ? "nav-disclosure-active" : ""
            }`}
            aria-expanded={scanExpanded}
            aria-controls="scan-submenu"
            aria-label={
              scanExpanded ? "Collapse Scans menu" : "Expand Scans menu"
            }
            title={scanExpanded ? "Collapse Scans menu" : "Expand Scans menu"}
            onClick={() => setScanExpanded((previous) => !previous)}
          >
            {scanExpanded ? (
              <ChevronDown size={16} />
            ) : (
              <ChevronRight size={16} />
            )}
          </button>
        </div>
        <div id="scan-submenu" className="nav-submenu" hidden={!scanExpanded}>
          {scanChildren.map(itemLink)}
        </div>
      </div>
    );
  }
  return (
    <>
      {open && (
        <button
          aria-label="Close navigation"
          onClick={onClose}
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
        />
      )}
      <aside
        className={`app-sidebar ${open ? "sidebar-open" : ""} ${
          collapsed ? "sidebar-collapsed" : ""
        }`}
        aria-label="Main navigation"
      >
        <div className="app-brand flex items-center justify-between gap-2 px-4 py-4">
          <a
            href={routeHref("dashboard")}
            onClick={onClose}
            className="flex min-w-0 items-center gap-3"
          >
            <span className="app-brand-mark">
              <Shield size={23} strokeWidth={2} />
            </span>
            <span className="nav-label min-w-0">
              <span className="block text-[17px] font-bold tracking-tight text-white">
                AppSec
              </span>
              <span className="block text-[10px] tracking-wide text-slate-400">
                LOCAL WORKSPACE
              </span>
            </span>
          </a>
          <button
            className="text-slate-400 lg:hidden"
            aria-label="Close navigation"
            onClick={onClose}
          >
            <X size={20} />
          </button>
        </div>
        <nav className="min-h-0 flex-1 overflow-y-auto px-3 pb-3">
          {groups.map((group) => (
            <div key={group.label} className="nav-group">
              <p className="nav-section-label">{group.label}</p>
              {group.items.map(navigationItem)}
            </div>
          ))}
        </nav>
        <div className="border-t border-slate-800/80 px-3 pt-3 pb-4">
          {itemLink({ page: "settings", label: "Settings", icon: Settings })}
          <div className="app-status nav-label mt-3 text-xs text-slate-400">
            <span
              className={`h-2 w-2 rounded-full ${
                online ? "bg-emerald-400" : "bg-slate-500"
              }`}
            />
            {online ? "Local API connected" : "Local API unavailable"}
          </div>
          <button
            className="nav-link sidebar-toggle mt-2 w-full"
            onClick={onToggle}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
            <span className="nav-label">Collapse sidebar</span>
          </button>
        </div>
      </aside>
    </>
  );
}
