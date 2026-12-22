import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { realpath, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import { ciPlanSchema, commitShaSchema, githubRepositorySchema } from '@appsec/shared';
import { runCiGate, ciExitCode } from './runner.js';

const exec = promisify(execFile);
const eventSchema = z.enum(['push', 'pull_request', 'workflow_dispatch']);
async function revision(root: string) {
  const { stdout } = await exec(
    '/usr/bin/git',
    ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', 'rev-parse', '--verify', 'HEAD^{commit}'],
    {
      cwd: root,
      timeout: 10000,
      maxBuffer: 1024,
      env: { PATH: '/usr/bin:/bin', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_OPTIONAL_LOCKS: '0' },
    },
  );
  return commitShaSchema.parse(stdout.trim());
}
async function main() {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted')
    throw new Error('GitHub-hosted CI required');
  const encoded = z
    .string()
    .max(12000)
    .regex(/^[A-Za-z0-9+/]+={0,2}$/)
    .parse(process.env.APPSEC_CI_PLAN);
  const plan = ciPlanSchema.parse(JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')));
  const workspace = await realpath(z.string().min(1).parse(process.env.GITHUB_WORKSPACE));
  const root = join(workspace, 'audit-target'),
    engine = join(workspace, 'appsec-engine');
  if (
    (await realpath(root)) !== root ||
    (await realpath(engine)) !== engine ||
    (await realpath(process.cwd())) !== engine
  )
    throw new Error('CI checkout layout mismatch');
  const repository = githubRepositorySchema.parse(process.env.GITHUB_REPOSITORY);
  if (repository !== plan.repository) throw new Error('Repository mismatch');
  const sha = commitShaSchema.parse(process.env.GITHUB_SHA);
  const [targetRevision, engineCommit] = await Promise.all([revision(root), revision(engine)]);
  if (targetRevision !== sha || engineCommit !== plan.engineCommit) throw new Error('Commit verification failed');
  const runId = z
    .string()
    .regex(/^\d{1,20}$/)
    .parse(process.env.GITHUB_RUN_ID);
  const runAttempt = z
    .string()
    .regex(/^\d{1,10}$/)
    .parse(process.env.GITHUB_RUN_ATTEMPT);
  const event = eventSchema.parse(process.env.GITHUB_EVENT_NAME);
  const output = join(await realpath(z.string().min(1).parse(process.env.RUNNER_TEMP)), 'appsec-ci-result.json');
  const result = await runCiGate(
    plan,
    { repository, revision: sha, engineCommit, runId, runAttempt, event },
    root,
    process.env,
  );
  await writeFile(output, JSON.stringify(result, null, 2), { flag: 'wx', mode: 0o600 });
  console.log(`AppSec Security Gate: ${result.outcome} (policy v${result.policyVersion})`);
  process.exitCode = ciExitCode(result.outcome);
}
void main().catch(() => {
  console.error('AppSec CI could not complete its authorized security gate.');
  process.exitCode = 2;
});
