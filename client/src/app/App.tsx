import { Suspense, useEffect, useState } from "react";
import { Bell, Menu, Plus, RefreshCw } from "lucide-react";
import type { HealthResponse } from "@appsec/shared";
import { cveApi } from "../lib/audit";
import { fetchHealth } from "../lib/health";
import { Sidebar } from "./Sidebar";
import { pageInfo, parseRoute, routeHref } from "./navigation";
import type { Page, RouteParams } from "./navigation";
import { useWorkspace } from "./useWorkspace";
import { AuditWorkspace } from "../features/audits/AuditWorkspace";
import { primary, secondary, ErrorNotice, Loading } from "../components/ui";

export function App() {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  const [revision, setRevision] = useState(0);
  const [open, setOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [health, setHealth] = useState<HealthResponse["data"] | null>(null);
  const [failed, setFailed] = useState(false);
  const [unread, setUnread] = useState<number>();
  const workspace = useWorkspace(route.scanId, revision);
  const info = pageInfo[route.page];
  const refresh = () => setRevision((value) => value + 1);

  useEffect(() => {
    const onHashChange = () => {
      setRoute(parseRoute(window.location.hash));
      setOpen(false);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [route.page]);
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);
  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    void fetchHealth(controller.signal)
      .then(setHealth)
      .catch(() => {
        if (!controller.signal.aborted) {
          setFailed(true);
          setHealth(null);
        }
      });
    return () => controller.abort();
  }, [revision]);

  useEffect(() => {
    let disposed = false;
    let pending = false;
    const update = async () => {
      if (pending) return;
      pending = true;
      try {
        const result = await cveApi.unread();
        if (!disposed) setUnread(result.unread);
      } catch {
        if (!disposed) setUnread(undefined);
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
  }, [revision, route.page]);

  function navigate(page: Page, params: RouteParams = {}) {
    if (params.scanId) workspace.rememberScan(params.scanId);
    window.location.hash = routeHref(page, params);
    setOpen(false);
  }

  return (
    <div className={`app-shell ${collapsed ? "sidebar-is-collapsed" : ""}`}>
      <Sidebar
        page={route.page}
        selectedScan={workspace.selected}
        open={open}
        collapsed={collapsed}
        onClose={() => setOpen(false)}
        onToggle={() => setCollapsed((value) => !value)}
        online={!!health && !failed}
      />
      <div className="app-main">
        <header className="app-topbar flex min-h-16 items-center justify-between gap-3 px-4 sm:px-7">
          <div className="flex min-w-0 items-center gap-3 text-sm">
            <button
              className="rounded-md p-2 text-slate-300 lg:hidden"
              aria-label="Open navigation"
              aria-expanded={open}
              onClick={() => setOpen(true)}
            >
              <Menu size={21} />
            </button>
            <span className="hidden text-slate-400 sm:inline">Workspace</span>
            <span className="hidden text-slate-600 sm:inline">/</span>
            <span className="truncate font-medium">{info.title}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              className={`${secondary} app-button-icon`}
              onClick={() => navigate("cve")}
              aria-label={`CVE alerts${
                unread === undefined ? "" : `, ${unread} unread`
              }`}
              title="CVE alerts"
            >
              <Bell size={16} />
              {unread !== undefined && unread > 0 && (
                <span className="rounded-full bg-teal-600 px-1.5 text-xs text-white">
                  {unread > 99 ? "99+" : unread}
                </span>
              )}
            </button>
            <button
              className={secondary}
              aria-label="Refresh workspace"
              title="Refresh workspace"
              onClick={refresh}
            >
              <RefreshCw size={15} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
            {route.page !== "newScan" && (
              <button
                className={primary}
                aria-label="New scan"
                title="New scan"
                onClick={() => navigate("newScan")}
              >
                <Plus size={16} />{" "}
                <span className="hidden min-[380px]:inline">New scan</span>
              </button>
            )}
          </div>
        </header>
        <main className="app-content">
          <div className="app-page-heading">
            <div>
              <h1>{info.title}</h1>
              <p className="mt-2 max-w-3xl text-sm text-slate-400">
                {info.description}
              </p>
            </div>
          </div>
          <div className="space-y-5">
            <ErrorNotice message={workspace.dataError} />
            <Suspense fallback={<Loading />}>
              <AuditWorkspace
                route={route}
                workspace={workspace}
                navigate={navigate}
                refresh={refresh}
                revision={revision}
                health={health}
                failed={failed}
              />
            </Suspense>
          </div>
        </main>
      </div>
    </div>
  );
}
