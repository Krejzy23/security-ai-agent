import { z } from 'zod';
import { fileURLToPath } from 'node:url';
import { loadEnvFile } from 'node:process';
import { existsSync } from 'node:fs';

const root = new URL('../../../', import.meta.url);
const envSchema = z.object({
  PORT: z.coerce.number().int().min(1024).max(65535).default(4317),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  APPROVED_PROJECT_ROOTS: z.string().default('[]'),
  NPM_CLI_PATH: z.string().optional(),
  SEMGREP_CLI_PATH: z.string().optional(),
  GITLEAKS_CLI_PATH: z.string().optional(),
  SEMGREP_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('1.190.0'),
  GITLEAKS_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('8.30.1'),
});

export function parseConfig(env: NodeJS.ProcessEnv) {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) throw new Error('Invalid server configuration');
  let approvedRoots: string[];
  try {
    approvedRoots = z.array(z.string().min(1).max(4096)).max(100).parse(JSON.parse(parsed.data.APPROVED_PROJECT_ROOTS));
  } catch {
    throw new Error('Invalid approved project roots');
  }
  return {
    port: parsed.data.PORT,
    logLevel: parsed.data.LOG_LEVEL,
    host: '127.0.0.1' as const,
    databasePath: fileURLToPath(new URL('data/appsec.sqlite', root)),
    clientPath: fileURLToPath(new URL('client/dist', root)),
    approvedRoots,
    npmCliPath: parsed.data.NPM_CLI_PATH ?? process.env.npm_execpath,
    semgrepCliPath: parsed.data.SEMGREP_CLI_PATH ?? '/opt/homebrew/bin/semgrep',
    gitleaksCliPath: parsed.data.GITLEAKS_CLI_PATH ?? '/opt/homebrew/bin/gitleaks',
    semgrepVersion: parsed.data.SEMGREP_VERSION,
    gitleaksVersion: parsed.data.GITLEAKS_VERSION,
  };
}

export function loadConfig() {
  const envFile = fileURLToPath(new URL('.env', root));
  if (existsSync(envFile)) loadEnvFile(envFile);
  return parseConfig(process.env);
}
export type Config = ReturnType<typeof parseConfig>;
