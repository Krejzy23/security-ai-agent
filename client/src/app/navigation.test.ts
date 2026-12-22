import { describe, expect, it } from 'vitest';
import { pagePaths, parseRoute, routeHref } from './navigation';
import type { Page } from './navigation';

describe('workspace navigation', () => {
  it('round-trips every navigation page', () => {
    for (const page of Object.keys(pagePaths) as Page[]) {
      expect(parseRoute(routeHref(page)).page).toBe(page);
    }
  });
  it('preserves selected scan, project and finding across links', () => {
    const params = { scanId: 'scan-1', projectId: 'project/2', findingId: 'finding & 3' };
    expect(parseRoute(routeHref('vulnerabilities', params))).toEqual({ page: 'vulnerabilities', ...params });
  });
  it('preserves both chosen comparison scans in the report link', () => {
    const params = { scanId: 'newer', baselineScanId: 'earlier' };
    expect(parseRoute(routeHref('reports', params))).toMatchObject({ page: 'reports', ...params });
  });
  it('falls back to the dashboard for an unknown path', () => {
    expect(parseRoute('#/unknown').page).toBe('dashboard');
  });
});
