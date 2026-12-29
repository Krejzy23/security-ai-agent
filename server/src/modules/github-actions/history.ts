import { projectConfig } from '../projects/approvals.js';
import { randomUUID } from 'node:crypto';
import { and, count, desc, eq } from 'drizzle-orm';
import { ciResultSchema, type CiResult } from '@appsec/shared';
import type { Config } from '../../config/index.js';
import type { AppDatabase } from '../../db/client.js';
import { ciRunImports, projects, securityPolicies } from '../../db/schema/index.js';
import { approvedRepository } from '../projects/github.js';
import { InputError } from '../projects/source.js';

export class CiHistory {
  constructor(
    private database: AppDatabase,
    private config: Config,
  ) {}
  private authorized(projectId: string) {
    const project = this.database.db.select().from(projects).where(eq(projects.id, projectId)).get();
    if (!project || project.sourceType !== 'github')
      throw new InputError('CI_SCOPE', 'Select a registered GitHub repository', 403);
    return approvedRepository(project.sourceReference, project.defaultBranch ?? '', projectConfig(this.database, this.config, project)).repository;
  }
  list(projectId: string, offset: number) {
    this.authorized(projectId);
    const db = this.database.db;
    return {
      records: db
        .select()
        .from(ciRunImports)
        .where(eq(ciRunImports.projectId, projectId))
        .orderBy(desc(ciRunImports.importedAt), desc(ciRunImports.id))
        .limit(50)
        .offset(offset)
        .all(),
      total: db.select({ total: count() }).from(ciRunImports).where(eq(ciRunImports.projectId, projectId)).get()!.total,
    };
  }
  import(projectId: string, input: CiResult) {
    const repository = this.authorized(projectId);
    const result = ciResultSchema.parse(input);
    if (repository !== result.repository)
      throw new InputError('CI_SCOPE', 'Summary repository does not match the authorized asset', 403);
    const db = this.database.db;
    return db.transaction(() => {
      const policy = db
        .select()
        .from(securityPolicies)
        .where(and(eq(securityPolicies.id, result.policyId), eq(securityPolicies.projectId, projectId)))
        .get();
      if (!policy?.enabled || policy.version !== result.policyVersion || policy.config.findingScope !== 'all')
        throw new InputError('CI_POLICY', 'Summary does not match a known enabled CI policy version', 409);
      const existing = db
        .select()
        .from(ciRunImports)
        .where(
          and(
            eq(ciRunImports.projectId, projectId),
            eq(ciRunImports.runId, result.runId),
            eq(ciRunImports.runAttempt, result.runAttempt),
          ),
        )
        .get();
      if (existing) {
        if (JSON.stringify(existing.result) !== JSON.stringify(result))
          throw new InputError('CI_CONFLICT', 'A different summary exists for this run attempt', 409);
        return existing;
      }
      const record = {
        id: randomUUID(),
        projectId,
        runId: result.runId,
        runAttempt: result.runAttempt,
        importedAt: new Date().toISOString(),
        result,
      };
      db.insert(ciRunImports).values(record).run();
      return record;
    });
  }
}
