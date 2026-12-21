import type { ScannerId } from '@appsec/shared';
import type { Config } from '../../config/index.js';
import { trustedCli, inWorkspace, executeNpm } from './runner.js';
import { localVersion } from './local-runner.js';
import { InputError } from '../projects/source.js';

export async function scannerRegistry(config: Config) {
  const ids: ScannerId[] = ['npm-audit', 'semgrep', 'gitleaks'];
  return Promise.all(ids.map(async id => {
    let version: string | null = null;
    let reason: string | null = null;
    try {
      version = await inWorkspace(async directory => {
        const signal = AbortSignal.timeout(10000);
        if (id !== 'npm-audit') return (await localVersion(id, config, directory, signal)).version;
        const cli = await trustedCli(config.npmCliPath);
        const result = await executeNpm(cli, 'version', directory, signal);
        if (result.code !== 0 || !/^\d+\.\d+\.\d+$/.test(result.stdout.trim())) throw new Error();
        return result.stdout.trim();
      });
    } catch (error) {
      reason = error instanceof InputError ? error.message : 'Scanner unavailable';
    }
    return { id, available: version !== null, version, reason, networkRequired: id === 'npm-audit' };
  }));
}
