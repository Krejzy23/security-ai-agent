import { useEffect, useState } from 'react';
import { auditApi, watchScan } from '../lib/audit';
import type { Finding, Project, Scan, ScanDetail, Scanner } from '../lib/audit';

export const isActive = (scan: Pick<Scan, 'status'> | null | undefined) => scan?.status === 'queued' || scan?.status === 'running';
const message = (error: unknown) => error instanceof Error ? error.message : 'Request failed';

export function useWorkspace(requestedScan: string | undefined, revision: number) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [storedScans, setScans] = useState<Scan[]>([]);
  const [deletedScanIds, setDeletedScanIds] = useState<Set<string>>(() => new Set());
  const [scanners, setScanners] = useState<Scanner[]>([]);
  const [loading, setLoading] = useState(true);
  const [scannerLoading, setScannerLoading] = useState(true);
  const [dataError, setDataError] = useState('');
  const [scannerError, setScannerError] = useState('');
  const [detailError, setDetailError] = useState('');
  const [lastScan, setLastScan] = useState('');
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [saved, setSaved] = useState<{ scanId: string; rows: Finding[] } | null>(null);
  const scans = storedScans.filter(scan => !deletedScanIds.has(scan.id));
  const selected = [requestedScan, lastScan, scans[0]?.id].find(id => id && !deletedScanIds.has(id)) || '';

  useEffect(() => { if (requestedScan) setLastScan(requestedScan); }, [requestedScan]);

  useEffect(() => {
    let disposed = false;
    setLoading(true); setScannerLoading(true); setDataError(''); setScannerError('');
    void Promise.allSettled([auditApi.projects(), auditApi.scans()]).then(([p, s]) => {
      if (disposed) return;
      if (p.status === 'fulfilled') setProjects(p.value);
      if (s.status === 'fulfilled') setScans(s.value);
      const failures = [p, s].filter(item => item.status === 'rejected');
      if (failures[0]) setDataError(message(failures[0].reason));
      setLoading(false);
    });
    void auditApi.scanners().then(rows => { if (!disposed) setScanners(rows); })
      .catch(error => { if (!disposed) setScannerError(message(error)); })
      .finally(() => { if (!disposed) setScannerLoading(false); });
    return () => { disposed = true; };
  }, [revision]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setDetailError(''); setDetail(null); setSaved(null);
    let loaded = false;
    const update = (scan: ScanDetail) => {
      if (controller.signal.aborted) return;
      setDetail(scan);
      setScans(previous => {
        const existing = previous.some(item => item.id === scan.id);
        const items = existing ? previous.map(item => item.id === scan.id ? scan : item) : [scan, ...previous];
        return items;
      });
      if (!isActive(scan) && !loaded) {
        loaded = true;
        void auditApi.findings(selected).then(rows => {
          if (!controller.signal.aborted) setSaved({ scanId: selected, rows });
        }).catch(error => { if (!controller.signal.aborted) setDetailError(message(error)); });
      }
    };
    void (async () => {
      try {
        const scan = await auditApi.scan(selected);
        update(scan);
        if (isActive(scan) && !controller.signal.aborted) {
          await watchScan(selected, controller.signal, update);
        }
      } catch (error) {
        if (!controller.signal.aborted) setDetailError(message(error));
      }
    })();
    return () => controller.abort();
  }, [selected, revision]);

  const rememberScan = (id: string) => setLastScan(id);
  const forgetScan = (id: string) => {
    setDeletedScanIds(previous => new Set([...previous, id]));
    setScans(previous => previous.filter(scan => scan.id !== id));
    setLastScan(previous => previous === id ? '' : previous);
    setDetail(previous => previous?.id === id ? null : previous);
    setSaved(previous => previous?.scanId === id ? null : previous);
  };
  const updateReview = (id: string, reviewStatus: Finding['reviewStatus']) => setSaved(previous =>
    previous ? { ...previous, rows: previous.rows.map(finding => finding.id === id ? { ...finding, reviewStatus } : finding) } : previous);
  return {
    projects, scans, scanners, loading, scannerLoading, dataError, scannerError, detailError,
    selected, rememberScan, forgetScan, detail: detail?.id === selected ? detail : null,
    findings: saved?.scanId === selected ? saved.rows : [], resultsLoaded: saved?.scanId === selected,
    updateReview,
  };
}
export type Workspace = ReturnType<typeof useWorkspace>;
