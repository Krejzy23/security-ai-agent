import { and, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import { ciAttemptCheckSchema,ciAttemptInputSchema,ciInspectionInputSchema,ciInspectionSchema,ciRemoteRunSchema,commitShaSchema,type CiInspectionInput,type CiInspection } from '@appsec/shared';
import { projects,ciRunImports } from '../../db/schema/index.js';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { InputError } from '../projects/source.js';
import { approvedRepository } from '../projects/github.js';
import { projectConfig } from '../projects/approvals.js';
import { exportWorkflow } from './workflow.js';

const path = '.github/workflows/appsec-security.yml';
const githubId = z.number().int().positive().safe();
const workflow = z.object({ id:githubId, path:z.literal(path), state:z.string().max(60) });
const runList = z.object({
  workflow_runs:z.array(z.object({
    id:githubId, run_attempt:githubId, workflow_id:githubId, head_sha:commitShaSchema,
    repository:z.object({ full_name:z.string().max(140) }),
    head_branch:z.string().max(255).nullable(), path:z.string().max(512),
    created_at:z.iso.datetime(), event:z.string().max(64), status:z.string().max(48),
    conclusion:z.string().max(48).nullable(),
  })).max(20),
});
const remoteFile = z.object({type:z.literal('file'),path:z.literal(path),encoding:z.literal('base64'),
  content:z.string().max(160000).regex(/^[a-zA-Z0-9+/=\n\r]+$/)});
const invalid=()=>new InputError('CI_REMOTE','GitHub returned an inconsistent or unsupported response.',502);

async function readGitHub(url:string,token:string|undefined,signal:AbortSignal,send:typeof fetch){
  try{
    const response=await send(url,{
      method:'GET', redirect:'error', signal, cache:'no-store',
      headers:{Accept:'application/vnd.github+json','User-Agent':'AppSec-Local-Review',
        ...(token ? {Authorization:'Bearer '+token}:{} )},
    });
    if(!response.ok){
      await response.body?.cancel();
      if(response.status===404) return null;
      if(response.status===401 || response.status===403 || response.status===429)
        throw new InputError('CI_ACCESS','Check repository read permissions and GitHub API limits.',403);
      throw invalid();
    }
    const reader=response.body?.getReader();
    if(!reader) throw invalid();
    const chunks:Buffer[]=[];
    let size=0;
    for(;;){
      const {value,done}=await reader.read();
      if(done) break;
      size+=value.byteLength;
      if(size>1024*1024){await reader.cancel();throw invalid();}
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  }catch(error){
    if(error instanceof InputError) throw error;
    throw new InputError('CI_NETWORK','Cannot read the GitHub API. Check connectivity and retry.',502);
  }
}

function approvedScope(database:AppDatabase,config:Config,projectId:string){

    const project=database.db.select().from(projects).where(eq(projects.id,projectId)).get();
    if(!project || project.sourceType!=='github') throw new InputError('CI_SCOPE','Select an authorized GitHub asset',403);
    return approvedRepository(project.sourceReference,project.defaultBranch??'',projectConfig(database,config,project));

}

export async function inspectActions(database:AppDatabase,config:Config,projectId:string,request:CiInspectionInput,send:typeof fetch=fetch):Promise<CiInspection>{
  const input=ciInspectionInputSchema.parse(request);
  const scope=()=>approvedScope(database,config,projectId);
  const {repository,branch}=scope();
  const expected=input.expected && exportWorkflow(database,config,projectId,input.expected).yaml;
  const signal=AbortSignal.timeout(15000);
  const get=(suffix:string)=>readGitHub('https://api.github.com/repos/'+repository+suffix,config.githubToken,signal,send);
  const repo=z.object({full_name:z.string(),default_branch:z.string()}).safeParse(await get(''));
  if(!repo.success || repo.data.full_name.toLowerCase()!==repository.toLowerCase())
    throw new InputError('CI_ACCESS','Repository unavailable. Check name, approval and read access.',403);
  const ref='?ref='+encodeURIComponent(branch);
  const raw=await get('/contents/'+path+ref);
  let file:CiInspection['file']='missing';
  if(raw!==null){
    const value=remoteFile.safeParse(raw);
    if(!value.success)throw invalid();
    const actual=Buffer.from(value.data.content,'base64');
    file=expected===undefined?'present':actual.equals(Buffer.from(expected))?'identical':'different';
  }
  let activation:CiInspection['activation']='unknown';
  let workflowId:string|null=null;
  const runs:CiInspection['runs']=[];
  if(repo.data.default_branch===branch && raw!==null){
    const meta=await get('/actions/workflows/appsec-security.yml');
    if(meta!==null){
      const parsed=workflow.safeParse(meta);
      if(!parsed.success)throw invalid();
      workflowId=String(parsed.data.id);
      activation=parsed.data.state==='active'?'active':parsed.data.state.startsWith('disabled_')?'disabled':'unknown';
      const listed=runList.safeParse(await get('/actions/workflows/'+workflowId+'/runs?per_page=20&branch='+encodeURIComponent(branch)));
      if(!listed.success) throw invalid();
      const ids=listed.data.workflow_runs.map(row=>String(row.id));
      const imports=ids.length?database.db.select().from(ciRunImports).where(and(eq(ciRunImports.projectId,projectId),inArray(ciRunImports.runId,ids))).all():[];
      for(const row of listed.data.workflow_runs){
        if(row.repository.full_name.toLowerCase()!==repository.toLowerCase() || row.workflow_id!==parsed.data.id ||
          row.head_branch!==branch || row.path.split('@')[0]!==path) throw invalid();
        const id=String(row.id),attempt=String(row.run_attempt);
        const summary=imports.find(item=>item.runId===id && item.runAttempt===attempt)?.result;
        const match=summary && summary.revision===row.head_sha && summary.event===row.event && summary.repository===repository;
        runs.push({id,attempt,revision:row.head_sha,createdAt:row.created_at,
          event:ciRemoteRunSchema.shape.event.catch('other').parse(row.event),
          status:ciRemoteRunSchema.shape.status.catch('other').parse(row.status),
          conclusion:ciRemoteRunSchema.shape.conclusion.catch('other').parse(row.conclusion),
          summary:!summary?'not_imported':match?'metadata_match':'mismatch'});
      }
    }
  }
  const current=scope();
  if(current.repository!==repository || current.branch!==branch)throw new InputError('CI_SCOPE','Authorization changed. Refresh and retry.',409);
  if(input.expected && expected!==exportWorkflow(database,config,projectId,input.expected).yaml)throw invalid();
  return ciInspectionSchema.parse({repository,branch,checkedAt:new Date().toISOString(),file,activation,workflowId,runs});
}

const artifactList = z.object({
  total_count:z.number().int().nonnegative(),
  artifacts:z.array(z.object({name:z.string().max(200),expired:z.boolean()})).max(2),
});

// Compare GitHub's run envelope only. No artifact binary, logs or YAML are executed or downloaded here.
export async function checkAttempt(database:AppDatabase,config:Config,projectId:string,
  request:z.infer<typeof ciAttemptInputSchema>,send:typeof fetch=fetch){
  const {recordId}=ciAttemptInputSchema.parse(request);
  const scope=approvedScope(database,config,projectId);
  const row=database.db.select().from(ciRunImports).where(and(eq(ciRunImports.projectId,projectId),
    eq(ciRunImports.id,recordId))).get();
  if(!row || row.result.repository!==scope.repository)throw new InputError('CI_SCOPE','Imported attempt unavailable',404);
  const {runId,runAttempt,result}=row;
  const id=ciRemoteRunSchema.shape.id.parse(runId);
  const attempt=ciRemoteRunSchema.shape.attempt.parse(runAttempt);
  const signal=AbortSignal.timeout(15000);
  const base='https://api.github.com/repos/'+scope.repository+'/actions/runs/'+id;
  const remote=runList.shape.workflow_runs.element.safeParse(
    await readGitHub(base+'/attempts/'+attempt,config.githubToken,signal,send));
  if(!remote.success)throw new InputError('CI_ACCESS','Attempt unavailable. Check Actions read access and repository.',403);
  const run=remote.data;
  if(String(run.id)!==id || String(run.run_attempt)!==attempt ||
    run.repository.full_name.toLowerCase()!==scope.repository.toLowerCase() || run.path.split('@')[0]!==path ||
    run.head_branch!==scope.branch)throw new InputError('CI_SCOPE','Attempt is outside the authorized workflow or branch.',403);
  const matches=result.revision===run.head_sha && result.event===run.event;
  const name='appsec-gate-'+id+'-'+attempt;
  let artifact:'available'|'expired'|'missing'|'unavailable'='unavailable';
  if(matches){
    const value=await readGitHub(base+'/artifacts?per_page=2&name='+name,config.githubToken,signal,send);
    if(value!==null){
      const parsed=artifactList.safeParse(value);
      if(!parsed.success) throw invalid();
      const {artifacts,total_count}=parsed.data;
      if(total_count===0 && artifacts.length===0) artifact='missing';
      if(total_count===1 && artifacts.length===1 && artifacts[0]?.name===name){
        artifact=artifacts[0].expired?'expired':'available';
      }
    }
  }
  const current=approvedScope(database,config,projectId);
  if(current.repository!==scope.repository || current.branch!==scope.branch)throw invalid();
  return ciAttemptCheckSchema.parse({
    checkedAt:new Date().toISOString(),matches,artifact,revision:run.head_sha,
    status:ciRemoteRunSchema.shape.status.catch('other').parse(run.status),
    conclusion:ciRemoteRunSchema.shape.conclusion.catch('other').parse(run.conclusion),
  });
}
