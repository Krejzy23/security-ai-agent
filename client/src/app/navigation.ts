export const pagePaths = {
  dashboard: '/', assets: '/assets', discovery: '/discovery',
  scans: '/scans', newScan: '/scans/new', history: '/scans/history', vulnerabilities: '/scans/vulnerabilities', management: '/vulnerabilities',
  lab: '/testing-lab', reports: '/reports', cve: '/cve-monitor', ai: '/ai-assistant', memory: '/knowledge-base',
  policies: '/devsecops/policies', gates: '/devsecops/gates', githubActions: '/devsecops/github-actions',
  configurations: '/configurations', settings: '/settings',
} as const;
export type Page = keyof typeof pagePaths;
export type Route = { page: Page; scanId?: string; projectId?: string; findingId?: string; baselineScanId?: string; scanner?: string; branch?: string };
export type RouteParams = Omit<Route, 'page'>;

export function parseRoute(hash: string): Route {
  const [path = '/', query = ''] = hash.replace(/^#/, '').split('?', 2);
  const page = (Object.keys(pagePaths) as Page[]).find(key => pagePaths[key] === path) ?? 'dashboard';
  const params = new URLSearchParams(query);
  return { page, scanId: params.get('scan') ?? undefined, projectId: params.get('project') ?? undefined, findingId: params.get('finding') ?? undefined, ...(params.has('baseline') ? { baselineScanId: params.get('baseline')! } : {}), ...(params.has('scanner') ? { scanner: params.get('scanner')! } : {}), ...(params.has('branch') ? { branch: params.get('branch')! } : {}) };
}
export function routeHref(page: Page, params: RouteParams = {}) {
  const query = new URLSearchParams();
  if (params.scanId) query.set('scan', params.scanId);
  if (params.baselineScanId) query.set('baseline', params.baselineScanId);
  if (params.projectId) query.set('project', params.projectId);
  if (params.scanner) query.set('scanner', params.scanner);
  if (params.branch) query.set('branch', params.branch);
  if (params.findingId) query.set('finding', params.findingId);
  return `#${pagePaths[page]}${query.size ? '?' + query.toString() : ''}`;
}
export const pageInfo: Record<Page, { title: string; description: string }> = {
  dashboard: { title: 'Dashboard', description: 'Security posture and recent activity across your authorized workspace.' },
  assets: { title: 'Assets', description: 'Register and manage the local directories and GitHub repositories you are authorized to audit.' },
  discovery: { title: 'Discovery', description: 'Inspect the locally available scanner tools and your registered source inventory.' },
  scans: { title: 'Scans', description: 'Track individual scan runs, inspect scanner status and compare results.' },
  newScan: { title: 'New scan', description: 'Choose an authorized target, select scanners and review permissions before running an audit.' },
  history: { title: 'Scan history', description: 'Browse previous audits and open their reports.' },
  vulnerabilities: { title: 'Vulnerabilities', description: 'Filter reported findings, inspect their evidence and record human review.' },
  lab: { title: 'Testing lab', description: 'Run separately approved passive web checks and isolated mobile diagnostics.' },
  reports: { title: 'Reports', description: 'View scan summaries, compare results and export Markdown or JSON.' },
  management: { title: 'Vulnerability management', description: 'Track findings across audits, assign remediation and review retest evidence.' },
  cve: { title: 'CVE monitor', description: 'Monitor reported dependency CVEs and refresh advisory coverage for authorized assets.' },
  ai: { title: 'AI assistant', description: 'Prepare optional, explicitly approved assessments of scanner findings.' },
  memory: { title: 'Knowledge base', description: 'Record human verdicts, test observations and reviewed memory.' },
  policies: { title: 'Security policies', description: 'Configure and version deterministic scan policies for authorized projects.' },
  gates: { title: 'Security gates', description: 'Review recorded policy evaluations, required checks and finding limits.' },
  githubActions: { title: 'GitHub Actions', description: 'Export a pinned security workflow and inspect imported CI gate summaries.' },
  configurations: { title: 'Configurations', description: 'Inspect scanner versions, source constraints and execution requirements.' },
  settings: { title: 'Settings', description: 'Check the local service, AI provider availability and configured budgets.' },
};
