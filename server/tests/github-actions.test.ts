import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  ciPlanSchema,
  ciResultSchema,
  ciWorkflowInputSchema,
  type CiResult,
  type CiWorkflowInput,
  type SecurityPolicyConfig,
} from '@appsec/shared';
import { openDatabase, type AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { parseConfig } from '../src/config/index.js';
import { projects } from '../src/db/schema/index.js';
import { SecurityPolicyService } from '../src/modules/security-policies/service.js';
import { checkAttempt, inspectActions } from '../src/modules/github-actions/inspect.js';
import { exportWorkflow } from '../src/modules/github-actions/workflow.js';
import { runCiGate, ciExitCode } from '../src/modules/github-actions/runner.js';
import { CiHistory } from '../src/modules/github-actions/history.js';
import { ScanService } from '../src/modules/scans/service.js';

const repository = 'owner/authorized-app';
const config = parseConfig({ APPROVED_GITHUB_REPOS: JSON.stringify([repository]) });
const policyConfig: SecurityPolicyConfig = {
  findingScope: 'all',
  limits: { critical: 0, high: 0, medium: null, low: null, info: null, unknown: null },
  requiredScanners: ['npm-audit'],
  blockSecrets: false,
  blockIncomplete: true,
};
const metadata = {
  repository,
  revision: 'a'.repeat(40),
  engineCommit: 'b'.repeat(40),
  runId: '123',
  runAttempt: '1',
  event: 'pull_request' as const,
};
let db: AppDatabase;
let projectId: string;
let request: CiWorkflowInput;
let root: string;
let policyService: SecurityPolicyService;
const fixture = await readFile(new URL('./fixtures/npm-audit.json', import.meta.url), 'utf8');
beforeEach(async () => {
  db = openDatabase(':memory:');
  applyMigrations(db);
  root = await realpath(await mkdtemp(join(tmpdir(), 'appsec-ci-test-')));
  projectId = randomUUID();
  db.db
    .insert(projects)
    .values({
      id: projectId,
      name: 'CI fixture',
      sourceType: 'github',
      sourceReference: repository,
      defaultBranch: 'main',
      createdAt: '2026-01-01',
      updatedAt: '2026-01-01',
    })
    .run();
  policyService = new SecurityPolicyService(db);
  const policy = policyService.savePolicy(projectId, { expectedVersion: null, enabled: true, config: policyConfig });
  request = {
    policyId: policy.id,
    engineRepository: 'owner/engine',
    engineCommit: metadata.engineCommit,
    scanners: ['npm-audit'],
    authorized: true,
    networkConsent: true,
  };
});
afterEach(async () => {
  db.close();
  await rm(root, { force: true, recursive: true });
});

const workflow = () => exportWorkflow(db, config, projectId, request);
const mockScan = (database: AppDatabase, scannerConfig: ReturnType<typeof parseConfig>) =>
  new ScanService(database, scannerConfig, async (_root, _roots, _cli, _signal, version) => {
    version('10.9.8');
    return { stdout: fixture, code: 1, packages: { 'node_modules/lodash': { version: '4.17.20' } } };
  });

describe('GitHub Actions integration', () => {
  it('checks only the approved workflow and links imported attempts by metadata without trusting the artifact', async()=>{
    const result = await runCiGate(workflow().plan,metadata,root,{},mockScan);
    new CiHistory(db,config).import(projectId,result);
    const path='.github/workflows/appsec-security.yml';
    const calls:string[]=[];
    const send:typeof fetch=async(url,init)=>{
      expect(init?.method).toBe('GET');
      expect(init?.redirect).toBe('error');
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer LOCAL_TEST_ONLY');
      calls.push(String(url));
      const row={id:123,run_attempt:1,workflow_id:91,head_sha:metadata.revision,repository:{full_name:repository},
        head_branch:'main',path,created_at:'2026-01-01T00:00:00Z',event:metadata.event,status:'completed',conclusion:'failure',
        name:'PRIVATE_MARKER',html_url:'https://example.invalid/PRIVATE_MARKER'};
      const replies=[
        {full_name:repository,default_branch:'main'},
        {path,type:'file',encoding:'base64',content:Buffer.from(workflow().yaml).toString('base64')},
        {id:91,state:'active',path},
        {workflow_runs:[row,{...row,run_attempt:2},{...row,id:124,status:'future_state',conclusion:null}]},
      ];
      return Response.json(replies[calls.length-1]);
    };
    const response=await inspectActions(db,{...config,githubToken:'LOCAL_TEST_ONLY'},projectId,{consent:true,expected:request},send);
    expect(response).toMatchObject({activation:'active',file:'identical',workflowId:'91',runs:[
      {summary:'metadata_match',attempt:'1'},{summary:'not_imported',attempt:'2'},{status:'other',conclusion:null}
    ]});
    expect(JSON.stringify(response)).not.toMatch(/PRIVATE_MARKER|LOCAL_TEST_ONLY|example.invalid|APPSEC_CI_PLAN/);
    const base='https://api.github.com/repos/'+repository;
    expect(calls).toEqual([base,base+'/contents/'+path+'?ref=main',base+'/actions/workflows/appsec-security.yml',
      base+'/actions/workflows/91/runs?per_page=20&branch=main']);
    expect(new CiHistory(db,config).list(projectId,0).total).toBe(1);
  });

  it('checks one imported attempt without fetching the archive and signals a different revision',async()=>{
    const result=await runCiGate(workflow().plan,metadata,root,{},mockScan);
    const record=new CiHistory(db,config).import(projectId,result);
    const file='.github/workflows/appsec-security.yml';
    const row={id:123,run_attempt:1,workflow_id:91,head_sha:metadata.revision,repository:{full_name:repository},
      head_branch:'main',path:file,created_at:'2026-01-01T00:00:00Z',event:metadata.event,status:'completed',conclusion:'failure'};
    const input={recordId:record.id,consent:true as const};
    const urls:string[]=[];
    const send:typeof fetch=async url=>{
      urls.push(String(url));
      return Response.json(urls.length===1?row:{total_count:1,artifacts:[{
        name:'appsec-gate-123-1',expired:true,archive_download_url:'https://example.invalid/never',
      }]});
    };
    expect(await checkAttempt(db,config,projectId,input,send)).toMatchObject({matches:true,artifact:'expired',conclusion:'failure'});
    expect(urls).toEqual(['https://api.github.com/repos/'+repository+'/actions/runs/123/attempts/1',
      'https://api.github.com/repos/'+repository+'/actions/runs/123/artifacts?per_page=2&name=appsec-gate-123-1']);
    expect(await checkAttempt(db,config,projectId,input,async()=>Response.json({...row,head_sha:'c'.repeat(40)})))
      .toMatchObject({matches:false,artifact:'unavailable'});
    await expect(checkAttempt(db,config,projectId,input,async()=>Response.json({...row,head_branch:'other'}))).rejects.toThrow();
    await expect(checkAttempt(db,config,projectId,{...input,recordId:randomUUID()},send)).rejects.toThrow();
    expect(urls.length).toBe(2);
  });

  it('requires explicit consent and repository approval before contacting GitHub',async()=>{
    let calls=0;
    const mock:typeof fetch=async()=>{ calls++;throw new Error('unexpected'); };
    await expect(inspectActions(db,parseConfig({}),projectId,{consent:true},mock)).rejects.toThrow();
    await expect(inspectActions(db,config,randomUUID(),{consent:true},mock)).rejects.toThrow();
    await expect(inspectActions(db,config,projectId,{consent:false as true},mock)).rejects.toThrow();
    await expect(inspectActions(db,config,projectId,{consent:true,expected:{...request,policyId:randomUUID()}},mock)).rejects.toThrow();
    expect(calls).toBe(0);
  });

  it('rejects renamed repositories, redirects, oversized and malformed replies without exposing remote text',async()=>{
    for(const send of [
      async()=>Response.json({full_name:'another/asset',default_branch:'main'}),
      async()=>Response.redirect('https://example.invalid/PRIVATE_MARKER'),
      async()=>new Response('PRIVATE_MARKER'.repeat(100000)),
      async()=>new Response('PRIVATE_MARKER'),
      async()=>new Response('PRIVATE_MARKER',{status:403}),
      async()=>{ throw new Error('PRIVATE_MARKER'); },
    ]){
      await expect(inspectActions(db,config,projectId,{consent:true},send)).rejects.toThrow(/GitHub|Repository/);
    }
  });

  it('distinguishes a missing workflow from YAML drift and keeps branch-specific reads scoped',async()=>{
    for(const present of [false,true]){
      let n=0;
      const send:typeof fetch=async()=>{
        n++;
        if(n===1)return Response.json({full_name:repository,default_branch:'release'});
        if(n!==2)throw new Error('Unexpected request');
        return present ? Response.json({type:'file',path:'.github/workflows/appsec-security.yml',
          encoding:'base64',content:Buffer.from('different').toString('base64')}) : new Response(null,{status:404});
      };
      expect(await inspectActions(db,config,projectId,{consent:true,expected:request},send)).toMatchObject({
        activation:'unknown',file:present?'different':'missing',runs:[],workflowId:null,
      });
      expect(n).toBe(2);
    }
  });

  it('exports a pinned workflow with read-only permissions, separate checkouts, and a policy snapshot', () => {
    const result = workflow();
    expect(result.filename).toBe('appsec-security.yml');
    expect(result.yaml).toContain('pull_request:');
    expect(result.yaml).not.toContain('pull_request_target');
    expect(result.yaml).toContain('contents: read');
    expect(result.yaml).toContain('persist-credentials: false');
    expect(result.yaml).toContain('package-manager-cache: false');
    expect(result.yaml).toContain('npm ci --ignore-scripts');
    expect(result.yaml).toContain('ref: ${{ github.sha }}');
    expect(result.yaml).toContain('path: audit-target');
    expect(result.yaml).not.toContain('working-directory: audit-target');
    expect(result.yaml).not.toContain('continue-on-error');
    expect(result.yaml.match(/uses: [^@]+@[a-f0-9]{40}/g)).toHaveLength(4);
    const encoded = result.yaml.match(/APPSEC_CI_PLAN: '([^']+)'/)![1]!;
    expect(ciPlanSchema.parse(JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')))).toEqual(result.plan);
    expect(result.plan.policy.id).toBe(request.policyId);
    expect(result.yaml).not.toContain('Install pinned Gitleaks');
    const multi = exportWorkflow(db, config, projectId, { ...request, scanners: ['npm-audit', 'semgrep', 'gitleaks'] });
    expect(multi.yaml).toContain('sha256sum --check --strict');
    expect(multi.yaml).toContain('semgrep==');
  });
  it('rejects unauthorized sources, changed policies, injection, network transfer without consent, and unsupported scopes', () => {
    expect(() => exportWorkflow(db, parseConfig({}), projectId, request)).toThrow('not in the approved');
    expect(ciWorkflowInputSchema.safeParse({ ...request, authorized: false }).success).toBe(false);
    expect(ciWorkflowInputSchema.safeParse({ ...request, networkConsent: false }).success).toBe(false);
    expect(ciWorkflowInputSchema.safeParse({ ...request, engineRepository: "owner/repo'\nrun: bad" }).success).toBe(
      false,
    );
    expect(ciWorkflowInputSchema.safeParse({ ...request, engineCommit: 'main' }).success).toBe(false);
    const version2 = policyService.savePolicy(projectId, {
      expectedVersion: 1,
      enabled: true,
      config: { ...policyConfig, findingScope: 'new' },
    });
    expect(() => workflow()).toThrow('current enabled policy');
    request.policyId = version2.id;
    expect(() => workflow()).toThrow('all-findings policy');
    const version3 = policyService.savePolicy(projectId, {
      expectedVersion: 2,
      enabled: true,
      config: { ...policyConfig, blockSecrets: true },
    });
    request.policyId = version3.id;
    expect(() => workflow()).toThrow('every required scanner');
    const version4 = policyService.savePolicy(projectId, {
      expectedVersion: 3,
      enabled: true,
      config: { ...policyConfig, requiredScanners: ['osv-scanner'] },
    });
    request.policyId = version4.id;
    expect(() => workflow()).toThrow('every required scanner');
  });
  it('runs the existing policy engine against offline fixture findings and handles scanner failure', async () => {
    const result = await runCiGate(workflow().plan, metadata, root, {}, mockScan);
    expect(result.outcome).toBe('failed');
    expect(ciExitCode(result.outcome)).toBe(1);
    expect(result.checks.some((check) => check.code === 'severity_limit' && check.outcome === 'failed')).toBe(true);
    expect(JSON.stringify(result)).not.toContain('lodash');
    const policy = policyService.savePolicy(projectId, {
      expectedVersion: 1,
      enabled: true,
      config: { ...policyConfig, limits: { ...policyConfig.limits, high: 100 } },
    });
    request.policyId = policy.id;
    const passed = await runCiGate(workflow().plan, metadata, root, {}, mockScan);
    expect(passed.outcome).toBe('passed');
    expect(ciExitCode(passed.outcome)).toBe(0);
    const failure = await runCiGate(
      workflow().plan,
      metadata,
      root,
      {},
      (database, scannerConfig) =>
        new ScanService(database, scannerConfig, async () => {
          throw new Error('test secret');
        }),
    );
    expect(failure.outcome).toBe('failed');
    expect(failure.scanners[0]?.status).toBe('failed');
    expect(JSON.stringify(failure)).not.toContain('test secret');
    expect(ciExitCode('inconclusive')).toBe(2);
    await expect(
      runCiGate(workflow().plan, { ...metadata, repository: 'other/repo' }, root, {}, mockScan),
    ).rejects.toThrow('authorized plan');
    await expect(
      runCiGate(workflow().plan, { ...metadata, engineCommit: 'c'.repeat(40) }, root, {}, mockScan),
    ).rejects.toThrow('authorized plan');
  });
  it('imports only bounded matching summaries, preserves runs and rejects conflicting attempts', async () => {
    const result = await runCiGate(workflow().plan, metadata, root, {}, mockScan);
    const history = new CiHistory(db, config);
    const created = history.import(projectId, result);
    expect(policyService.overview().find(row=>row.projectId===projectId)).toMatchObject({
      state:'no_scan',ci:{outcome:result.outcome,current:true,revision:result.revision},
    });
    expect(history.import(projectId, result).id).toBe(created.id);
    expect(history.list(projectId, 0).total).toBe(1);
    expect(() => history.import(projectId, { ...result, revision: 'c'.repeat(40) })).toThrow('different summary');
    expect(() => history.import(projectId, { ...result, repository: 'other/repo' })).toThrow('does not match');
    expect(() => history.import(projectId, { ...result, policyId: randomUUID() })).toThrow('known enabled');
    expect(ciResultSchema.safeParse({ ...result, rawSecret: 'bad' }).success).toBe(false);
    expect(ciResultSchema.safeParse({ ...result, outcome: 'passed' }).success).toBe(false);
    expect(
      ciResultSchema.safeParse({ ...result, checks: [{ ...result.checks[0], label: 'arbitrary text' }] }).success,
    ).toBe(false);
    const rerun: CiResult = { ...result, runAttempt: '2' };
    history.import(projectId, rerun);
    expect(history.list(projectId, 0).total).toBe(2);
  });
});
