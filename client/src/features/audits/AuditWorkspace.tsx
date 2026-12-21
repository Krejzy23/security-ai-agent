import { useEffect, useState } from 'react';
import { FolderOpen, ScanLine, ShieldAlert, History } from 'lucide-react';
import { auditApi, watchScan } from '../../lib/audit';
import type { Project, Scan, ScanDetail, Finding, Scanner } from '../../lib/audit';
import type { ScannerId } from '@appsec/shared';

const card = 'rounded-xl border border-slate-800 bg-[#171e27] p-5';
const button = 'rounded-lg bg-teal-300 px-4 py-2 text-sm font-semibold text-slate-900 hover:bg-teal-200 disabled:opacity-40';
const input = 'w-full rounded-lg border border-slate-700 bg-[#101419] px-3 py-2 text-slate-100';
const active = (scan: ScanDetail | null) => scan?.status === 'queued' || scan?.status === 'running';
const severityColor: Record<string, string> = { critical: 'text-red-300', high: 'text-orange-300', medium: 'text-yellow-300', low: 'text-sky-300' };

export function AuditWorkspace() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [selected, setSelected] = useState('');
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [resultsLoaded, setResultsLoaded] = useState(false);
  const [scanners, setScanners] = useState<Scanner[]>([]);
  const [selectedScanners, setSelectedScanners] = useState<ScannerId[]>(['npm-audit']);
  const [name, setName] = useState('');
  const [path, setPath] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [refresh, setRefresh] = useState(0);
  const showError = (reason: unknown) => setError(reason instanceof Error ? reason.message : 'Request failed');

  useEffect(() => {
    let disposed = false;
    Promise.all([auditApi.projects(), auditApi.scans(), auditApi.scanners()]).then(([p, s, scanners]) => {
      if (disposed) return;
      setProjects(p);
      setScans(s);
      setScanners(scanners);
      setSelectedScanners(previous => previous.filter(id => scanners.some(scanner => scanner.id === id && scanner.available)));
      setSelected(previous => previous || s[0]?.id || '');
    }).catch(reason => { if (!disposed) showError(reason); });
    return () => { disposed = true; };
  }, [refresh]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setDetail(null);
    setFindings([]);
    setResultsLoaded(false);
    const update = (scan: ScanDetail) => {
      if (controller.signal.aborted) return;
      setDetail(scan);
      if (!active(scan)) {
        void auditApi.findings(selected).then(rows => { if (!controller.signal.aborted) { setFindings(rows); setResultsLoaded(true); } }).catch(showError);
        void auditApi.scans().then(rows => { if (!controller.signal.aborted) setScans(rows); }).catch(showError);
      }
    };
    async function follow() {
      try {
        const scan = await auditApi.scan(selected);
        update(scan);
        if (active(scan)) await watchScan(selected, controller.signal, update);
      } catch (reason) { if (!controller.signal.aborted) showError(reason); }
    }
    void follow();
    return () => controller.abort();
  }, [selected, refresh]);

  async function perform(action: () => Promise<void>) {
    setBusy(true); setError('');
    try { await action(); } catch (reason) { showError(reason); } finally { setBusy(false); }
  }
  return (
    <section className="mt-10 space-y-5">
      <div className="flex items-center justify-between"><h2 className="text-xl font-semibold">Authorized audits</h2><button className="text-sm text-teal-300" onClick={() => setRefresh(value => value + 1)}>Refresh</button></div>
      {error && <p role="alert" className="rounded-lg border border-red-800 bg-red-950/30 p-3 text-red-200">{error}</p>}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className={card}>
          <h3 className="flex items-center gap-2 font-semibold"><FolderOpen size={19}/> Register project</h3>
          <form className="mt-4 space-y-3" onSubmit={event => {
            event.preventDefault();
            if (!authorized) return;
            void perform(async () => { const project = await auditApi.register(name, path); setProjects(items => [...items, project]); setName(''); setPath(''); setAuthorized(false); });
          }}>
            <label className="block text-sm">Project name<input className={input} value={name} onChange={event => setName(event.target.value)} required maxLength={100}/></label>
            <label className="block text-sm">Approved absolute directory<input className={input} value={path} onChange={event => setPath(event.target.value)} required placeholder="/Users/…/project"/></label>
            <p className="text-xs text-slate-400">Add the exact canonical directory to APPROVED_PROJECT_ROOTS in the server configuration.</p>
            <label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)}/> I own this project or have explicit permission to audit it.</label>
            <button className={button} disabled={busy || !authorized}>Register project</button>
          </form>
        </div>
        <div className={card}>
          <h3 className="flex items-center gap-2 font-semibold"><ScanLine size={19}/> Select scanners</h3>
          <div className="mt-4 space-y-3">
            {scanners.length === 0 && <p className="text-sm text-slate-400">Checking scanner availability…</p>}
            {scanners.map(scanner => <label key={scanner.id} className="flex items-start gap-3 rounded-lg border border-slate-700 p-3 text-sm">
              <input type="checkbox" disabled={!scanner.available} checked={selectedScanners.includes(scanner.id)} onChange={event => setSelectedScanners(previous => event.target.checked ? [...previous, scanner.id] : previous.filter(id => id !== scanner.id))}/>
              <span><strong>{scanner.id}</strong> · {scanner.available ? scanner.version : 'Unavailable'}<span className="block text-xs text-slate-400">{scanner.reason ?? (scanner.networkRequired ? 'Dependency audit · requires network consent' : scanner.id === 'semgrep' ? 'Local static analysis · bundled rules' : 'Local secret detection · redacted results')}</span></span>
            </label>)}
          </div>
          {selectedScanners.includes('npm-audit') && <><p className="mt-3 text-sm text-slate-400">Dependency names and versions are sent to the public npm registry.</p><label className="mt-4 flex gap-2 text-sm"><input type="checkbox" checked={consent} onChange={event => setConsent(event.target.checked)}/> Allow network access for the next scan.</label></>}
          <div className="mt-4 space-y-2">
            {projects.length === 0 && <p className="text-sm text-slate-400">No registered projects.</p>}
            {projects.map(project => <div key={project.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-700 p-3"><div className="min-w-0"><p className="font-medium">{project.name}</p><p className="break-all text-xs text-slate-400">{project.sourceReference}</p></div><button className={button} disabled={busy || !selectedScanners.length || (selectedScanners.includes('npm-audit') && !consent)} onClick={() => void perform(async () => { const result = await auditApi.start(project.id, selectedScanners, consent); setConsent(false); setSelected(result.id); setRefresh(value => value + 1); })}>Run audit</button></div>)}
          </div>
        </div>
      </div>
      <div className="grid gap-5 lg:grid-cols-[1fr_2fr]">
        <div className={card}><h3 className="flex items-center gap-2 font-semibold"><History size={19}/> Scan history</h3><div className="mt-4 space-y-2">{scans.length === 0 && <p className="text-sm text-slate-400">No scans recorded.</p>}{scans.map(scan => <button key={scan.id} onClick={() => setSelected(scan.id)} className={`w-full rounded-lg border p-3 text-left text-sm ${selected === scan.id ? 'border-teal-400' : 'border-slate-700'}`}><strong>{projects.find(project => project.id === scan.projectId)?.name ?? 'Project'}</strong><span className="ml-2 capitalize text-slate-400">{scan.status}</span><p className="text-xs text-slate-400">{new Date(scan.createdAt).toLocaleString()}</p></button>)}</div></div>
        <div className={card}><h3 className="flex items-center gap-2 font-semibold"><ShieldAlert size={19}/> Scan results</h3>
          {!detail && <p className="mt-4 text-sm text-slate-400">Select or start a scan.</p>}
          {detail && <div className="mt-4" aria-live="polite">
            <div className="flex items-center justify-between"><p className="font-semibold capitalize">{detail.status}</p>{active(detail) && <button className="rounded border border-slate-600 px-3 py-1 text-sm" disabled={busy} onClick={() => void perform(async () => { setDetail(await auditApi.cancel(detail.id)); setRefresh(value => value + 1); })}>Cancel</button>}</div>
            {active(detail) && <div className="my-4 h-2 overflow-hidden rounded bg-slate-700"><div className="h-full w-1/3 animate-pulse rounded bg-teal-300"/></div>}
            {detail.runs.map(run => <div key={run.scannerId} className="mt-2 text-sm text-slate-400"><p>{run.scannerId} · {run.version ?? 'Version pending'} · {run.status}</p>{run.summary && <p className="text-xs">{run.summary.total ?? 0} reported {run.scannerId === 'npm-audit' ? 'vulnerable package entries' : 'findings'}{run.summary.snapshotFiles !== undefined ? ` · ${run.summary.snapshotFiles} snapshot files · ${run.summary.skippedEntries} excluded entries` : ''}</p>}{run.safeError && <p className="text-red-300">{run.safeError}</p>}</div>)}
            {!active(detail) && <p className="my-4 text-sm">{resultsLoaded ? `${findings.length} normalized findings${detail.status === 'completed' && findings.length === 0 ? ' · no findings reported by selected scanners' : detail.status !== 'completed' ? ' · scan incomplete' : ''}` : 'Loading findings…'}</p>}
            <div className="space-y-3">{findings.map(finding => <article key={finding.id} className="rounded-lg border border-slate-700 p-3"><p className={`text-xs font-semibold uppercase ${severityColor[finding.severity] ?? 'text-slate-400'}`}>{finding.severity} · {finding.category}</p><p className="mt-1 font-medium">{finding.title}</p><p className="text-sm text-slate-400">{finding.packageName ? `${finding.packageName}@${finding.packageVersion} · ` : ''}{finding.ruleId}</p><p className="mt-1 break-all text-xs text-slate-400">{finding.relativePath}{finding.line ? `:${finding.line}` : ''} {finding.identifiers.join(' · ')}</p><p className="mt-2 text-sm">{finding.description}</p>{finding.redactedEvidence && <p className="mt-1 text-xs text-slate-400">Evidence: {finding.redactedEvidence}</p>}</article>)}</div>
          </div>}
        </div>
      </div>
    </section>
  );
}
