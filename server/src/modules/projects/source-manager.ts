import type { projects } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { approvedProject, InputError } from './source.js';
import { approvedRepository, withGitHubSource } from './github.js';

type Project = typeof projects.$inferSelect;
export async function authorizeSource(project: Project, config: Config, branch: string | undefined, githubConsent: boolean) {
  if (project.sourceType === 'local') {
    if (branch !== undefined) throw new InputError('INVALID_BRANCH', 'Local sources do not support branch selection');
    await approvedProject(project.sourceReference, config.approvedRoots);
    return null;
  }
  if (!githubConsent) throw new InputError('GITHUB_CONSENT', 'GitHub network access requires explicit consent', 403);
  return approvedRepository(project.sourceReference, branch ?? project.defaultBranch ?? '', config).branch;
}

export async function withScanSource<T>(project: Project, config: Config, branch: string | null, signal: AbortSignal,
  use: (root: string, revision: string | null) => Promise<T>) {
  if (project.sourceType === 'local') return use(await approvedProject(project.sourceReference, config.approvedRoots), null);
  return withGitHubSource(project.sourceReference, branch ?? '', config, signal, use);
}
