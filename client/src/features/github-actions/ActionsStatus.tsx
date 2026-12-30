import {useState} from "react";
import type {CiAttemptCheck,CiInspection, CiWorkflowInput} from "@appsec/shared";
import {githubActionsApi,type Project} from "../../lib/audit";
import {Panel,ErrorNotice,primary,secondary,formatDate} from "../../components/ui";

const fileLabels = {
  identical: "Exact match with generated YAML",
  different: "Different from generated YAML",
  present: "Found · generate YAML to compare",
  missing: "File unavailable or missing",
};
const matches = {
  metadata_match: "Metadata matches · unverified JSON",
  not_imported: "No local summary for this attempt",
  mismatch: "Summary metadata conflict",
};

export function ActionsStatus({project,expected}:{project:Project;expected?:CiWorkflowInput}) {
  const [authorized,setAuthorized]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [snapshot,setSnapshot]=useState<{result:CiInspection;expected?:CiWorkflowInput}>();
  const data=snapshot?.expected===expected ? snapshot?.result : undefined;
  const repo="https://github.com/"+project.sourceReference;
  async function check(){
    if(!authorized || busy) return;
    setBusy(true);
    setError("");
    setSnapshot(undefined);
    try{
      const result=await githubActionsApi.inspect(project.id,{consent:true,expected});
      setSnapshot({result,expected});
    }catch(cause){
      setError(cause instanceof Error?cause.message:"GitHub read failed.");
    }finally{
      setBusy(false);
      setAuthorized(false);
    }
  }
  return <Panel title="GitHub Actions status" description="Read-only check · .github/workflows/appsec-security.yml">
    <div className="space-y-4">
      <label className="flex items-start gap-3 text-sm">
        <input type="checkbox" className="mt-1" checked={authorized} disabled={busy}
          onChange={event=>setAuthorized(event.target.checked)}/>
        <span className="break-all">Allow one GitHub API check for {project.sourceReference} · {project.defaultBranch}.
          The local server sends the repository and branch and uses its configured token if present.
          Workflow comparison stays local. No changes or CI jobs are requested.</span>
      </label>
      <div className="flex flex-wrap gap-2">
        <button className={primary} disabled={busy||!authorized} onClick={()=>void check()}>
          {busy?"Checking GitHub…":expected?"Check installation and compare YAML":"Check installation"}
        </button>
        <a className={secondary} href={repo+"/actions/workflows/appsec-security.yml"} target="_blank" rel="noopener noreferrer">Open workflow on GitHub ↗</a>
      </div>
      <p className="text-xs text-slate-400">For private assets, configure APPSEC_GITHUB_TOKEN on the server with Contents and Actions read access to the selected repository.</p>
      <ErrorNotice message={error}/>
      {data && <>
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="app-stat"><p className="app-kicker">Workflow file</p>
            <p className={data.file==="identical"?"text-teal-300":"text-amber-300"}>{fileLabels[data.file]}</p></div>
          <div className="app-stat"><p className="app-kicker">Actions state</p><p>{data.activation}</p></div>
          <div className="app-stat"><p className="app-kicker">Last checked</p><p>{formatDate(data.checkedAt)}</p></div>
        </div>
        {data.file==="different" && <p className="text-amber-300">Review the repository version and current policy before replacing a customized file.</p>}
        {data.file==="missing" && <p>Check read access, branch and workflow path. If absent, review the exported file and add it through GitHub.</p>}
        {data.activation==="unknown" && data.file!=="missing" && <p>Actions registration could not be confirmed. Verify the default branch and Actions permissions in GitHub.</p>}
        {data.activation==="disabled" && <p>The workflow is disabled. Review it in GitHub before enabling it.</p>}
        {data.workflowId && <div>
          <h3 className="font-semibold">Recent runs · {data.branch}</h3>
          <p className="mb-3 text-xs text-slate-400">Up to 20 latest attempts for this branch. GitHub reports the workflow conclusion. Matching metadata cannot authenticate uploaded JSON.</p>
          {!data.runs.length && <p>No recorded runs for this branch.</p>}
          <div className="app-table-wrap max-h-96">
            <table className="app-table">
              <thead><tr><th>Run / attempt</th><th>Event · revision</th><th>GitHub</th><th>Local import</th></tr></thead>
              <tbody>{data.runs.map(run=><tr key={run.id+"-"+run.attempt}>
                <td><a className="text-teal-300 underline" target="_blank" rel="noopener noreferrer"
                  href={repo+"/actions/runs/"+run.id+"/attempts/"+run.attempt}>#{run.id} / {run.attempt} ↗</a>
                  <p className="text-xs">{formatDate(run.createdAt)}</p></td>
                <td>{run.event}<p className="font-mono text-xs">{run.revision.slice(0,12)}</p></td>
                <td>{run.status} · {run.conclusion??"pending"}</td>
                <td className={run.summary==="mismatch"?"text-amber-300":""}>{matches[run.summary]}</td>
              </tr>)}</tbody>
            </table>
          </div>
          <p className="mt-3 text-xs text-slate-400">Open a run to review the matching attempt. Download its gate summary and import the JSON below. Refresh after import.</p>
        </div>}
      </>}
    </div>
  </Panel>;
}

export function AttemptCheck({project,id}:{project:Project;id:string}){
  const [result,setResult]=useState<CiAttemptCheck>();
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  async function check(){
    setBusy(true);
    setResult(undefined);
    setError("");
    try{setResult(await githubActionsApi.checkAttempt(project.id,id));}
    catch(cause){setError(cause instanceof Error?cause.message:"Attempt unavailable");}
    finally{setBusy(false);}
  }
  return <section className="space-y-2 rounded-lg border border-slate-700 p-3">
    <p className="text-xs">Check this attempt on GitHub once. Sends repository, run ID and attempt to GitHub using server credentials if configured. Only the approved branch is accepted.</p>
    <button className={secondary} disabled={busy} onClick={()=>void check()}>{busy?"Checking…":"Allow read and check attempt"}</button>
    <ErrorNotice message={error}/>
    {result && <div role="status">
      <p className={result.matches?"text-teal-300":"text-amber-300"}>{result.matches?"Event and revision match":"Event or revision mismatch"} · {formatDate(result.checkedAt)}</p>
      <p>GitHub: {result.status} · {result.conclusion??"pending"} · Artifact: {result.artifact}</p>
      <p className="break-all font-mono">{result.revision}</p>
      <p className="text-xs">Only metadata checked. The JSON contents remain unverified.</p>
    </div>}
  </section>;
}
