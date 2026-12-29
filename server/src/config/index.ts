import { z } from 'zod';
import { fileURLToPath } from 'node:url';
import { loadEnvFile } from 'node:process';
import { existsSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { githubRepositorySchema } from '@appsec/shared';

const root = new URL('../../../', import.meta.url);
const localService = z.string().regex(/^http:\/\/127\.0\.0\.1:[1-9]\d{3,4}$/).refine(value => Number(new URL(value).port) <= 65535);
const testUrl = z.string().max(512).regex(/^http:\/\/127\.0\.0\.1:[1-9]\d{3,4}\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]*$/).refine(value => Number(new URL(value).port) <= 65535);
const activeUrl = z.string().max(512).regex(/^http:\/\/127\.0\.0\.1:[1-9]\d{3,4}\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\?[A-Za-z][A-Za-z0-9_]{0,31}=[A-Za-z0-9_-]{1,64}$/).refine(value => Number(new URL(value).port) <= 65535);
const androidName = z.string().max(200).regex(/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/);
const dynamicAndroid = z.object({ sha256: z.string().regex(/^[a-f0-9]{64}$/), packageName: androidName, activity: androidName }).strict().refine(target => target.activity.startsWith(target.packageName + '.'));
const labTargetSchema = z.object({ projectRoot: z.string().min(1).max(4096), zapUrl: testUrl.optional(), zapCrawlUrls: z.array(testUrl).min(1).max(10).optional(), zapActiveUrl: activeUrl.optional(), zapActiveIsolated: z.literal(true).optional(), artifact: z.string().max(512).regex(/^(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+\.(?:apk|ipa)$/).refine(value => !value.split('/').some(part => part === '.' || part === '..')).optional(), expo: z.literal(true).optional(), dynamicAndroid: dynamicAndroid.optional() }).strict().refine(target => {
  if (target.dynamicAndroid && !target.artifact?.endsWith('.apk')) return false;
  if (!target.zapCrawlUrls && !target.zapActiveUrl) return true;
  if (!target.zapUrl) return false;
  const seed = new URL(target.zapUrl);
  return (!target.zapCrawlUrls || (new Set(target.zapCrawlUrls).size === target.zapCrawlUrls.length && target.zapCrawlUrls.includes(target.zapUrl) && target.zapCrawlUrls.every(url => new URL(url).origin === seed.origin))) &&
    (!target.zapActiveUrl || (target.zapActiveIsolated === true && new URL(target.zapActiveUrl).origin === seed.origin));
});
const envSchema = z.object({
  PORT: z.coerce.number().int().min(1024).max(65535).default(4317),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  APPSEC_ASSET_APPROVALS: z.enum(['true', 'false']).default('false'),
  APPROVED_PROJECT_ROOTS: z.string().default('[]'),
  APPROVED_GITHUB_REPOS: z.string().default('[]'),
  APPSEC_GITHUB_TOKEN: z.string().max(500).regex(/^[A-Za-z0-9_]+$/).optional(),
  NPM_CLI_PATH: z.string().optional(),
  SEMGREP_CLI_PATH: z.string().optional(),
  GITLEAKS_CLI_PATH: z.string().optional(),
  OSV_SCANNER_CLI_PATH: z.string().optional(),
  TRIVY_CLI_PATH: z.string().optional(),
  SEMGREP_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('1.190.0'),
  GITLEAKS_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('8.30.1'),
  OSV_SCANNER_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('2.8.0'),
  TRIVY_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).default('0.77.0'),
  APPSEC_LAB_TARGETS: z.string().default('[]'),
  ZAP_API_URL: localService.optional(),
  ZAP_API_KEY: z.string().min(1).max(500).optional(),
  ZAP_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).optional(),
  MOBSF_API_URL: localService.optional(),
  MOBSF_API_KEY: z.string().min(1).max(500).optional(),
  MOBSF_DYNAMIC_DEVICE: z.string().regex(/^(?:emulator-\d{4,5}|127\.0\.0\.1:[1-9]\d{3,4})$/).refine(value => Number(value.split(/[-:]/).at(-1)) <= 65535).optional(),
  MOBSF_DYNAMIC_ISOLATED: z.enum(['true', 'false']).default('false'),
  MOBSF_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).optional(),
  EXPO_DOCTOR_IMAGE: z.string().regex(/^(?:[a-z0-9][a-z0-9._/:-]*@)?sha256:[a-f0-9]{64}$/).optional(),
  EXPO_DOCTOR_SDK_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).optional(),
  EXPO_DOCTOR_VERSION: z.string().regex(/^\d+\.\d+\.\d+$/).optional(),
  DOCKER_CLI_PATH: z.string().default('/usr/local/bin/docker'),
  DOCKER_SOCKET_PATH: z.string().max(4096).regex(/^\/[A-Za-z0-9._/ -]+\.sock$/).refine(value => !value.split('/').includes('..')).default('/var/run/docker.sock'),
  EXPO_DOCTOR_SNAPSHOT_ROOT: z.string().max(4096).optional(),
  AI_OPENAI_ENABLED: z.enum(['true', 'false']).default('false'),
  AI_OLLAMA_ENABLED: z.enum(['true', 'false']).default('false'),
  OPENAI_API_KEY: z.string().min(1).max(500).optional(),
  AI_OPENAI_MODEL: z.string().regex(/^[A-Za-z0-9._-]{1,100}$/).optional(),
  AI_OLLAMA_MODEL: z.string().regex(/^[A-Za-z0-9._:-]{1,100}$/).optional(),
  AI_OPENAI_INPUT_USD_PER_MTOK: z.coerce.number().finite().positive().max(1000).optional(),
  AI_OPENAI_OUTPUT_USD_PER_MTOK: z.coerce.number().finite().positive().max(1000).optional(),
  AI_SCAN_TOKEN_LIMIT: z.coerce.number().int().min(4096).max(1000000).default(16000),
  AI_DAILY_TOKEN_LIMIT: z.coerce.number().int().min(4096).max(5000000).default(50000),
  AI_MAX_OUTPUT_TOKENS: z.coerce.number().int().min(256).max(2048).default(768),
  AI_DAILY_USD_LIMIT: z.coerce.number().finite().positive().max(100).default(0.25),
});

export function parseConfig(env: NodeJS.ProcessEnv) {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) throw new Error('Invalid server configuration');
  if (parsed.data.MOBSF_DYNAMIC_ISOLATED === 'true' && (!parsed.data.MOBSF_DYNAMIC_DEVICE || !parsed.data.MOBSF_API_URL || !parsed.data.MOBSF_API_KEY || !parsed.data.MOBSF_VERSION)) throw new Error('Invalid isolated Android configuration');
  let approvedRoots: string[];
  let approvedGitHubRepos: string[];
  try {
    approvedRoots = z.array(z.string().min(1).max(4096)).max(100).parse(JSON.parse(parsed.data.APPROVED_PROJECT_ROOTS));
  } catch {
    throw new Error('Invalid approved project roots');
  }
  try {
    approvedGitHubRepos = z.array(githubRepositorySchema).max(100).parse(JSON.parse(parsed.data.APPROVED_GITHUB_REPOS));
  } catch {
    throw new Error('Invalid approved GitHub repository list');
  }
  let labTargets: z.infer<typeof labTargetSchema>[];
  try {
    labTargets = z.array(labTargetSchema).max(100).parse(JSON.parse(parsed.data.APPSEC_LAB_TARGETS));
    if (new Set(labTargets.map(target => target.projectRoot)).size !== labTargets.length ||
        // A lab mapping describes a target. Source access is resolved from the
        // current project grant at scan time, including after a revocation.
        labTargets.some(target => !isAbsolute(target.projectRoot) || resolve(target.projectRoot) !== target.projectRoot ||
          target.projectRoot === '/' || target.projectRoot.includes('\0') ||
          [parsed.data.PORT, 5173, Number(new URL(parsed.data.ZAP_API_URL ?? 'http://127.0.0.1:8080').port), Number(new URL(parsed.data.MOBSF_API_URL ?? 'http://127.0.0.1:8000').port)].includes(target.zapUrl ? Number(new URL(target.zapUrl).port) : -1))) throw new Error();
    if ([parsed.data.ZAP_API_URL, parsed.data.MOBSF_API_URL].some(url => url && [parsed.data.PORT, 5173].includes(Number(new URL(url).port)))) throw new Error();
  } catch { throw new Error('Invalid isolated lab configuration'); }
  return {
    lab: {
      targets: labTargets,
      zap: { url: parsed.data.ZAP_API_URL, key: parsed.data.ZAP_API_KEY, version: parsed.data.ZAP_VERSION },
      mobsf: { url: parsed.data.MOBSF_API_URL, key: parsed.data.MOBSF_API_KEY, version: parsed.data.MOBSF_VERSION, dynamicDevice: parsed.data.MOBSF_DYNAMIC_DEVICE, dynamicIsolated: parsed.data.MOBSF_DYNAMIC_ISOLATED === 'true' },
      expo: { image: parsed.data.EXPO_DOCTOR_IMAGE, version: parsed.data.EXPO_DOCTOR_VERSION, sdkVersion: parsed.data.EXPO_DOCTOR_SDK_VERSION, dockerPath: parsed.data.DOCKER_CLI_PATH, socketPath: parsed.data.DOCKER_SOCKET_PATH, snapshotRoot: parsed.data.EXPO_DOCTOR_SNAPSHOT_ROOT },
    },
    port: parsed.data.PORT,
    logLevel: parsed.data.LOG_LEVEL,
    host: '127.0.0.1' as const,
    databasePath: fileURLToPath(new URL('data/appsec.sqlite', root)),
    clientPath: fileURLToPath(new URL('client/dist', root)),
    assetApprovals: parsed.data.APPSEC_ASSET_APPROVALS === 'true',
    approvedRoots,
    approvedGitHubRepos,
    githubToken: parsed.data.APPSEC_GITHUB_TOKEN,
    npmCliPath: parsed.data.NPM_CLI_PATH ?? process.env.npm_execpath,
    semgrepCliPath: parsed.data.SEMGREP_CLI_PATH ?? '/opt/homebrew/bin/semgrep',
    gitleaksCliPath: parsed.data.GITLEAKS_CLI_PATH ?? '/opt/homebrew/bin/gitleaks',
    osvCliPath: parsed.data.OSV_SCANNER_CLI_PATH ?? '/opt/homebrew/bin/osv-scanner',
    trivyCliPath: parsed.data.TRIVY_CLI_PATH ?? '/opt/homebrew/bin/trivy',
    semgrepVersion: parsed.data.SEMGREP_VERSION,
    gitleaksVersion: parsed.data.GITLEAKS_VERSION,
    osvVersion: parsed.data.OSV_SCANNER_VERSION,
    trivyVersion: parsed.data.TRIVY_VERSION,
    ai: {
      openaiEnabled: parsed.data.AI_OPENAI_ENABLED === 'true',
      ollamaEnabled: parsed.data.AI_OLLAMA_ENABLED === 'true',
      openaiKey: parsed.data.OPENAI_API_KEY,
      openaiModel: parsed.data.AI_OPENAI_MODEL,
      ollamaModel: parsed.data.AI_OLLAMA_MODEL,
      inputRate: parsed.data.AI_OPENAI_INPUT_USD_PER_MTOK,
      outputRate: parsed.data.AI_OPENAI_OUTPUT_USD_PER_MTOK,
      scanTokens: parsed.data.AI_SCAN_TOKEN_LIMIT,
      dailyTokens: parsed.data.AI_DAILY_TOKEN_LIMIT,
      maxOutputTokens: parsed.data.AI_MAX_OUTPUT_TOKENS,
      dailyCostMicros: Math.floor(parsed.data.AI_DAILY_USD_LIMIT * 1000000),
    },
  };
}

export function loadConfig() {
  const envFile = fileURLToPath(new URL('.env', root));
  if (existsSync(envFile)) loadEnvFile(envFile);
  return parseConfig(process.env);
}
export type Config = ReturnType<typeof parseConfig>;
