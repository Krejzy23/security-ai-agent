import { randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { and, eq, inArray } from 'drizzle-orm';
import type { AssetReview } from '@appsec/shared';
import type { Config } from '../../config/index.js';
import type { AppDatabase } from '../../db/client.js';
import { assetApprovals, projects, scans, cveSchedules } from '../../db/schema/index.js';
import { approvedProject, InputError } from './source.js';

type Project = typeof projects.$inferSelect;
type Source = Pick<Project, 'sourceReference' | 'sourceType'>;

function fromEnvironment(config: Config, source: Source) {
  return (source.sourceType === 'local' ? config.approvedRoots : config.approvedGitHubRepos).includes(source.sourceReference);
}

export function approval(database: AppDatabase, config: Config, project: Project) {
  if (fromEnvironment(config, project)) return 'environment';
  if (!config.assetApprovals) return 'revoked';
  const grant = database.db.select().from(assetApprovals).where(eq(assetApprovals.projectId, project.id)).get();
  return grant && grant.sourceType === project.sourceType && grant.sourceReference === project.sourceReference &&
    grant.branch === project.defaultBranch ? 'browser' : 'revoked';
}

// Only extend the scanner's view for this one registered target.
export function projectConfig(database: AppDatabase, config: Config, project: Project, branch?: string): Config {
  const origin = approval(database, config, project);
  // Unapproved projects get no extra authority. The existing source validators
  // still enforce network consent and the exact allowlist on every access.
  if (origin !== 'browser') return config;
  if (project.sourceType === 'local') return { ...config, approvedRoots: [project.sourceReference] };
  if (branch !== undefined && branch !== project.defaultBranch)
    throw new InputError('INVALID_BRANCH', 'Only the branch approved in Assets can be scanned', 403);
  return { ...config, approvedGitHubRepos: [project.sourceReference] };
}

// A grant can be revoked while the local filesystem check is awaiting realpath.
export function checkStillApproved(database: AppDatabase, config: Config, project: Project) {
  if (approval(database, config, project) === 'revoked')
    throw new InputError('NOT_APPROVED', 'This asset requires approval in Assets', 403);
}

export function requireManagement(config: Config) {
  if (!config.assetApprovals) throw new InputError('DISABLED', 'Browser approvals are disabled', 403);
}

export async function reviewTarget(database: AppDatabase, config: Config, input: AssetReview) {
  requireManagement(config);
  if (input.sourceType !== 'github') {
    const path = resolve(input.path);
    if (dirname(path) === path || path === homedir() || path === dirname(homedir()) ||
        /\p{Cc}|\p{Cf}/u.test(input.path) || path.split('/').some(part => part.startsWith('.')))
      throw new InputError('INVALID_PATH', 'Choose a specific project directory outside hidden folders');
    input = { ...input, path: await approvedProject(input.path, [path]) };
  }
  const reference = input.sourceType === 'github' ? input.repository : input.path;
  const existing = database.db.select().from(projects).where(eq(projects.sourceReference, reference)).get();
  if (existing && approval(database, config, existing) !== 'revoked')
    throw new InputError('DUPLICATE_PROJECT', 'This asset is already approved', 409);
  if (existing && existing.defaultBranch !== (input.sourceType === 'github' ? input.branch : null))
    throw new InputError('INVALID_BRANCH', 'Restore the originally registered default branch', 409);
  const target = existing ? { ...input, name: existing.name } : input;
  return { target, existingId: existing?.id ?? null,
    environment: fromEnvironment(config, { sourceType: input.sourceType ?? 'local', sourceReference: reference }) };
}

export function registerApproved(database: AppDatabase, preview: Awaited<ReturnType<typeof reviewTarget>>) {
  const { target, existingId, environment } = preview;
  const now = new Date().toISOString();
  const project = {
    id: existingId ?? randomUUID(), name: target.name, sourceType: target.sourceType ?? 'local',
    sourceReference: target.sourceType === 'github' ? target.repository : target.path,
    defaultBranch: target.sourceType === 'github' ? target.branch : null, createdAt: now, updatedAt: now,
  };
  database.db.transaction(tx => {
    if (!existingId) tx.insert(projects).values(project).run();
    if (!environment) tx.insert(assetApprovals).values({
      projectId: project.id, sourceType: project.sourceType, sourceReference: project.sourceReference,
      branch: project.defaultBranch, approvedAt: now,
    }).run();
  });
  return project;
}

export function revokeApproval(database: AppDatabase, config: Config, id: string) {
  requireManagement(config);
  const db = database.db;
  return db.transaction(tx => {
    const project = tx.select().from(projects).where(eq(projects.id, id)).get();
    if (!project) throw new InputError('NOT_FOUND', 'Asset not found', 404);
    if (approval(database, config, project) !== 'browser')
      throw new InputError('NOT_MANAGED', 'Only browser approvals can be revoked here', 409);
    tx.delete(assetApprovals).where(eq(assetApprovals.projectId, id)).run();
    const schedules = tx.select().from(cveSchedules).where(eq(cveSchedules.projectId, id)).all().filter(row => row.enabled);
    tx.update(cveSchedules).set({ enabled: false, nextRunAt: null }).where(eq(cveSchedules.projectId, id)).run();
    const jobs = tx.select({ id: scans.id }).from(scans)
      .where(and(eq(scans.projectId, id), inArray(scans.status, ['running', 'queued']))).all();
    return { schedules, jobs };
  });
}
