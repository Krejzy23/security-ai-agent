import { z } from 'zod';
import { fileURLToPath } from 'node:url';
import { loadEnvFile } from 'node:process';
import { existsSync } from 'node:fs';

const root = new URL('../../../', import.meta.url);
const envSchema = z.object({
  PORT: z.coerce.number().int().min(1024).max(65535).default(4317),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

export function parseConfig(env: NodeJS.ProcessEnv) {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) throw new Error('Invalid server configuration');
  return {
    port: parsed.data.PORT,
    logLevel: parsed.data.LOG_LEVEL,
    host: '127.0.0.1' as const,
    databasePath: fileURLToPath(new URL('data/appsec.sqlite', root)),
    clientPath: fileURLToPath(new URL('client/dist', root)),
  };
}

export function loadConfig() {
  const envFile = fileURLToPath(new URL('.env', root));
  if (existsSync(envFile)) loadEnvFile(envFile);
  return parseConfig(process.env);
}
export type Config = ReturnType<typeof parseConfig>;
