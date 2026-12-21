import { useEffect, useState } from 'react';
import { Activity, Database, FolderOpen, History, ScanLine, Shield, ShieldAlert, RefreshCw } from 'lucide-react';
import type { HealthResponse } from '@appsec/shared';
import { fetchHealth } from '../lib/health';

const sections = [
  { title: 'Projects', detail: 'Register authorized local projects.', icon: FolderOpen },
  { title: 'Scanners', detail: 'Manage available security scanners.', icon: ScanLine },
  { title: 'Findings', detail: 'Review normalized security findings.', icon: ShieldAlert },
  { title: 'Scan history', detail: 'Inspect previous scan results.', icon: History },
];

export function App() {
  const [health, setHealth] = useState<HealthResponse['data'] | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    fetchHealth(controller.signal).then(setHealth).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    });
    return () => controller.abort();
  }, [attempt]);
  const apiStatus = failed ? 'Unreachable' : health ? 'Connected' : 'Checking…';
  const dbStatus = health?.database === 'connected' ? 'Connected' : health || failed ? 'Unavailable' : 'Checking…';
  const healthy = health?.status === 'ok';
  return (
    <div className="min-h-screen bg-[#101419] text-slate-100">
      <header className="border-b border-slate-800 bg-[#141a21]">
        <div className="mx-auto flex max-w-6xl items-center gap-3 px-6 py-5">
          <div className="rounded-lg bg-teal-400/10 p-2 text-teal-300"><Shield size={23} /></div>
          <div><p className="text-lg font-semibold">AppSec Platform</p><p className="text-xs text-slate-400">Local security workspace</p></div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-12">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div><p className="text-sm font-medium text-teal-300">Overview</p><h1 className="mt-2 text-3xl font-semibold tracking-tight">Security workspace</h1><p className="mt-2 text-slate-400">Monitor the local platform and prepare authorized audits.</p></div>
          <button className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-teal-400" onClick={() => { setHealth(null); setFailed(false); setAttempt(value => value + 1); }}><RefreshCw size={16} /> Refresh status</button>
        </div>
        <section aria-label="System status" aria-live="polite" className="mt-8 grid gap-4 sm:grid-cols-2">
          {[{ label: 'Local API', value: apiStatus, icon: Activity }, { label: 'SQLite database', value: dbStatus, icon: Database }].map(({ label, value, icon: Icon }) => (
            <div key={label} className="rounded-xl border border-slate-800 bg-[#171e27] p-5"><div className="flex items-center gap-2 text-sm text-slate-400"><Icon size={18}/>{label}</div><p className={`mt-3 text-xl font-semibold ${value === 'Connected' ? 'text-teal-300' : 'text-slate-100'}`}>{value}</p></div>
          ))}
        </section>
        <section className="mt-10"><h2 className="text-xl font-semibold">Audit modules</h2><p className="mt-1 text-sm text-slate-400">Available in upcoming milestones.</p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {sections.map(({ title, detail, icon: Icon }) => <article key={title} className="rounded-xl border border-slate-800 bg-[#171e27] p-5"><Icon size={22} className="text-slate-400"/><h3 className="mt-4 font-semibold">{title}</h3><p className="mt-2 text-sm leading-6 text-slate-400">{detail}</p></article>)}
          </div>
        </section>
        <p className="mt-8 text-sm text-slate-400">{healthy ? 'Platform foundation is ready.' : 'Check the local server and database migration.'} No audits have been run.</p>
      </main>
    </div>
  );
}
