import { projectConfig } from '../projects/approvals.js';
import { eq } from 'drizzle-orm';
import { ciPlanSchema, ciWorkflowInputSchema, type CiPlan, type CiWorkflowInput } from '@appsec/shared';
import type { Config } from '../../config/index.js';
import type { AppDatabase } from '../../db/client.js';
import { projects } from '../../db/schema/index.js';
import { approvedRepository } from '../projects/github.js';
import { InputError } from '../projects/source.js';
import { SecurityPolicyService } from '../security-policies/service.js';

export function exportWorkflow(database: AppDatabase, config: Config, projectId: string, input: CiWorkflowInput) {
  const request = ciWorkflowInputSchema.parse(input);
  const project = database.db.select().from(projects).where(eq(projects.id, projectId)).get();
  if (!project || project.sourceType !== 'github')
    throw new InputError('CI_SCOPE', 'Select a registered GitHub repository', 403);
  const { repository } = approvedRepository(project.sourceReference, project.defaultBranch ?? '', projectConfig(database, config, project));
  const policy = new SecurityPolicyService(database).policies(projectId).current;
  if (!policy?.enabled || policy.id !== request.policyId)
    throw new InputError('CI_POLICY', 'Select the current enabled policy and refresh after policy changes', 409);
  const plan = ciPlanSchema.safeParse({
    schemaVersion: 1,
    repository,
    engineRepository: request.engineRepository,
    engineCommit: request.engineCommit,
    policy,
    scanners: request.scanners,
    networkConsent: request.networkConsent,
    semgrepVersion: config.semgrepVersion,
    gitleaksVersion: config.gitleaksVersion,
  });
  if (!plan.success)
    throw new InputError(
      'CI_POLICY',
      'CI requires an all-findings policy and every required scanner, including Gitleaks when secret blocking is enabled',
      409,
    );
  return { filename: 'appsec-security.yml' as const, yaml: renderWorkflow(plan.data), plan: plan.data };
}

const checkout = 'actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8';
const node = 'actions/setup-node@a0853c24544627f65ddf259abe73b1d18a591444';
const upload = 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f';

export function renderWorkflow(input: CiPlan) {
  const plan = ciPlanSchema.parse(input);
  const encoded = Buffer.from(JSON.stringify(plan)).toString('base64');
  const steps = [
    `      - name: Verify authorized repository\n        run: test "\${GITHUB_REPOSITORY,,}" = '${plan.repository}'`,
    `      - name: Set up Node.js\n        uses: ${node}\n        with:\n          node-version: '22'\n          package-manager-cache: false`,
    `      - name: Check out trusted AppSec engine\n        uses: ${checkout}\n        with:\n          repository: '${plan.engineRepository}'\n          ref: '${plan.engineCommit}'\n          path: appsec-engine\n          persist-credentials: false\n          submodules: false\n          lfs: false`,
    `      - name: Build trusted engine\n        working-directory: appsec-engine\n        run: |\n          test "$(git rev-parse HEAD)" = '${plan.engineCommit}'\n          npm ci --ignore-scripts --no-audit --no-fund\n          npm rebuild better-sqlite3 --no-audit --no-fund\n          npm run build -w @appsec/shared\n          npm run build -w @appsec/server`,
  ];
  if (plan.scanners.includes('semgrep'))
    steps.push(
      `      - name: Install pinned Semgrep\n        run: |\n          python3 -m venv "$RUNNER_TEMP/appsec-semgrep"\n          "$RUNNER_TEMP/appsec-semgrep/bin/pip" install --disable-pip-version-check 'semgrep==${plan.semgrepVersion}'`,
    );
  if (plan.scanners.includes('gitleaks'))
    steps.push(
      `      - name: Install pinned Gitleaks\n        run: |\n          mkdir -p "$RUNNER_TEMP/appsec-bin"\n          cd "$RUNNER_TEMP/appsec-bin"\n          curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -O 'https://github.com/gitleaks/gitleaks/releases/download/v${plan.gitleaksVersion}/gitleaks_${plan.gitleaksVersion}_linux_x64.tar.gz'\n          curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 120 -O 'https://github.com/gitleaks/gitleaks/releases/download/v${plan.gitleaksVersion}/gitleaks_${plan.gitleaksVersion}_checksums.txt'\n          grep -E '^[a-f0-9]{64}  gitleaks_${plan.gitleaksVersion}_linux_x64\\.tar\\.gz$' gitleaks_${plan.gitleaksVersion}_checksums.txt | sha256sum --check --strict\n          tar -xzf gitleaks_${plan.gitleaksVersion}_linux_x64.tar.gz -- gitleaks`,
    );
  steps.push(
    `      - name: Check out audited revision\n        uses: ${checkout}\n        with:\n          path: audit-target\n          ref: \${{ github.sha }}\n          persist-credentials: false\n          submodules: false\n          lfs: false`,
    `      - name: Evaluate AppSec gate\n        working-directory: appsec-engine\n        env:\n          APPSEC_CI_PLAN: '${encoded}'\n        run: |\n          export NPM_CLI_PATH="$(realpath "$(command -v npm)")"\n          export SEMGREP_CLI_PATH="$RUNNER_TEMP/appsec-semgrep/bin/semgrep"\n          export GITLEAKS_CLI_PATH="$RUNNER_TEMP/appsec-bin/gitleaks"\n          node server/dist/modules/github-actions/cli.js`,
    `      - name: Upload safe gate summary\n        if: \${{ always() }}\n        uses: ${upload}\n        with:\n          name: appsec-gate-\${{ github.run_id }}-\${{ github.run_attempt }}\n          path: \${{ runner.temp }}/appsec-ci-result.json\n          if-no-files-found: warn\n          retention-days: 7`,
  );
  return `# AppSec policy version ${
    plan.policy.version
  }. Review changes and protect this workflow in GitHub.\nname: AppSec Security\n'on':\n  push:\n  pull_request:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  security-gate:\n    name: AppSec Security Gate\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    defaults:\n      run:\n        shell: bash\n    steps:\n${steps.join(
    '\n',
  )}\n`;
}
