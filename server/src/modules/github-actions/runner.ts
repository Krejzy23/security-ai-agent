import { realpath } from 'node:fs/promises';
import { ciPlanSchema, ciResultSchema, type CiPlan, type CiResult } from '@appsec/shared';
import { openDatabase, type AppDatabase } from '../../db/client.js';
import { applyMigrations } from '../../db/migration.js';
import { parseConfig, type Config } from '../../config/index.js';
import { projects, securityPolicies } from '../../db/schema/index.js';
import { ScanService } from '../scans/service.js';
import { SecurityPolicyService } from '../security-policies/service.js';

export type CiMetadata = Pick<CiResult, 'revision' | 'engineCommit' | 'runId' | 'runAttempt' | 'event' | 'repository'>;

// The CI process owns an ephemeral database. The regular scan and gate engines retain their normal validation and redaction.
export async function runCiGate(
  input: CiPlan,
  metadata: CiMetadata,
  target: string,
  env: NodeJS.ProcessEnv,
  createService: (db: AppDatabase, config: Config) => ScanService = (db, config) => new ScanService(db, config),
): Promise<CiResult> {
  const plan = ciPlanSchema.parse(input);
  if (metadata.repository !== plan.repository || metadata.engineCommit !== plan.engineCommit)
    throw new Error('CI source does not match the authorized plan');
  const root = await realpath(target);
  if (root !== target) throw new Error('Invalid CI target directory');
  const config = parseConfig({
    APPROVED_PROJECT_ROOTS: JSON.stringify([root]),
    NPM_CLI_PATH: env.NPM_CLI_PATH,
    SEMGREP_CLI_PATH: env.SEMGREP_CLI_PATH,
    GITLEAKS_CLI_PATH: env.GITLEAKS_CLI_PATH,
    SEMGREP_VERSION: plan.semgrepVersion,
    GITLEAKS_VERSION: plan.gitleaksVersion,
  });
  const database = openDatabase(':memory:');
  let service: ScanService | undefined;
  try {
    applyMigrations(database);
    const now = new Date().toISOString();
    database.db
      .insert(projects)
      .values({
        id: plan.policy.projectId,
        name: 'CI audit',
        sourceType: 'local',
        sourceReference: root,
        createdAt: now,
        updatedAt: now,
      })
      .run();
    database.db.insert(securityPolicies).values(plan.policy).run();
    service = createService(database, config);
    const id = await service.start(plan.policy.projectId, plan.scanners);
    const deadline = Date.now() + 15 * 60 * 1000;
    while (['queued', 'running'].includes(service.get(id).status) && Date.now() < deadline)
      await new Promise((resolve) => setTimeout(resolve, 50));
    await service.shutdown();
    const scan = service.get(id);
    const gate = new SecurityPolicyService(database).gate(id).primaryEvaluation;
    if (!gate) throw new Error('Security gate evaluation unavailable');
    return ciResultSchema.parse({
      schemaVersion: 1,
      ...metadata,
      policyId: plan.policy.id,
      policyVersion: plan.policy.version,
      outcome: gate.result.outcome,
      scanners: scan.runs.map((run) => ({ id: run.scannerId, status: run.status, version: run.version })),
      checks: gate.result.checks.map(({ code, label, outcome, actual, limit }) => ({
        code,
        label,
        outcome,
        actual,
        limit,
      })),
    });
  } finally {
    try {
      await service?.shutdown();
    } finally {
      database.close();
    }
  }
}

export const ciExitCode = (outcome: CiResult['outcome']) => (outcome === 'passed' ? 0 : outcome === 'failed' ? 1 : 2);
