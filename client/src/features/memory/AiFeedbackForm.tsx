import { useEffect, useState } from "react";
import { feedbackRatingSchema, prioritySchema } from "@appsec/shared";
import type { AiAction, AiAssessment } from "@appsec/shared";
import { memoryApi } from "../../lib/audit";

export function AiFeedbackForm({
  action,
  onSaved,
}: {
  action: AiAction;
  onSaved: () => void;
}) {
  const [detail,setDetail]=useState<Awaited<ReturnType<typeof memoryApi.feedbackDetail>>>();
  const [explanation,setExplanation]=useState("");
  const [remediation,setRemediation]=useState("");
  const [applied,setApplied]=useState("");
  const [retest,setRetest]=useState("");
  const [rating,setRating]=useState<NonNullable<Awaited<ReturnType<typeof memoryApi.feedback>>['rating']> | "">("");
  const [priority, setPriority] = useState<AiAssessment["priority"] | "">("");
  const [note, setNote] = useState("");
  const [remember, setRemember] = useState(false);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  useEffect(()=>{
    let active=true;
    void memoryApi.feedbackDetail(action.id).then(data=>{
      if(!active) return;
      setDetail(data);
      const entry=data.latest;
      if(!entry) return;
      setRating(entry.rating ?? "");
      setExplanation(entry.explanationRating ?? "");
      setRemediation(entry.remediationRating ?? "");
      setPriority(entry.expectedPriority ?? "");
      setApplied(entry.applied==null?"":String(entry.applied));
      setRetest(data.options.find(row=>row.id===entry.retestScanId)?.id ?? "");
      setNote(entry.note);
    }).catch(()=>{if(active)setStatus("Could not load previous review. Reopen to retry.");});
    return ()=>{active=false;};
  },[action.id]);
  if(!detail) return <p role="status">{status || "Loading review…"}</p>;
  const field = "w-full rounded border border-slate-700 bg-[#101419] p-2";
  return (
    <form
      className="space-y-2 rounded border border-slate-700 p-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!approved || !rating) return;
        setBusy(true);
        setStatus("");
        void memoryApi
          .feedback({
            actionId: action.id,
            rating,
            explanationRating:explanation?feedbackRatingSchema.parse(explanation):null,
            remediationRating:remediation?feedbackRatingSchema.parse(remediation):null,
            applied:applied===""?null:applied==="true",retestScanId:retest||null,
            expectedPriority: priority || null,
            note,
            remember,
            acknowledged: true,
          })
          .then((latest) => {
            setDetail({...detail,latest});
            setStatus("Human feedback saved.");
            setApproved(false);

            setRemember(false);
            onSaved();
          })
          .catch((error) =>
            setStatus(
              error instanceof Error ? error.message : "Feedback failed",
            ),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h4 className="font-medium">Review this AI assessment</h4>
      {detail.latest && <p className="text-xs text-teal-300">Last review · {new Date(detail.latest.createdAt).toLocaleString()} · {detail.latest.expectedPriority??"unlabeled"} · {detail.latest.retestScanId && detail.latest.observation?.replaceAll("_"," ")} Saving adds a new review. Memory requires fresh consent.</p>}
      <label className="block text-xs">
        Assessment quality
        <select
          className={field}
          value={rating}
          onChange={(event) =>
            setRating(feedbackRatingSchema.parse(event.target.value))
          }
        >
          <option disabled value="">Select a rating</option>
          <option value="helpful">Helpful</option>
          <option value="partial">Partially correct</option>
          <option value="incorrect">Incorrect</option>
        </select>
      </label>
      {(["Explanation","Suggested fix"] as const).map((text,index)=>
        <label key={text} className="block text-xs">{text}
          <select className={field} value={index?remediation:explanation} onChange={event=>(index?setRemediation:setExplanation)(event.target.value)}>
            <option value="">Unrated</option>
            {feedbackRatingSchema.options.map(value=><option key={value}>{value}</option>)}
          </select>
        </label>)}
      <button type="button" className="rounded border border-teal-700 p-2 text-xs text-teal-300"
        onClick={()=>setPriority(action.result?.priority??"")}>Confirm AI priority · {action.result?.priority}</button>
      <label className="block text-xs">
        Your expected priority (optional)
        <select
          className={field}
          value={priority}
          onChange={(event) =>
            setPriority(
              event.target.value
                ? prioritySchema.parse(event.target.value)
                : "",
            )
          }
        >
          <option value="">Not labeled</option>
          {["urgent", "high", "normal", "low", "unknown"].map((value) => (
            <option key={value}>{value}</option>
          ))}
        </select>
      </label>
      <label className="block text-xs">Did you apply this suggestion?
        <select className={field} value={applied} onChange={event=>{setApplied(event.target.value); setRetest("");}}>
          <option value="">Unreported</option><option value="true">Yes</option><option value="false">No</option>
        </select>
      </label>
      {applied==="true" && <label className="block text-xs">Retest of this scan after assessment
        <select className={field} value={retest} onChange={event=>setRetest(event.target.value)}>
          <option value="">No retest linked</option>
          {detail.options.map(row=><option key={row.id} value={row.id}>{new Date(row.createdAt).toLocaleString()} · {row.observation.replaceAll("_"," ")}</option>)}
        </select>
        {!detail.options.length && "Run a retest of the original scan first. "}
        Absence alone does not prove a fix.
      </label>}
      <label className="block text-xs">
        Correction / rationale
        <textarea
          className={field}
          rows={2}
          maxLength={1500}
          value={note}
          onChange={(event) => setNote(event.target.value)}
          placeholder="Local note. No source code or credentials."
        />
      </label>
      <label className="flex items-start gap-2 text-xs">
        <input
          type="checkbox"
          checked={remember}
          onChange={(event) => setRemember(event.target.checked)}
        />{" "}
        Approve structured labels for future memory
      </label>
      <label className="flex items-start gap-2 text-xs">
        <input
          type="checkbox"
          checked={approved}
          onChange={(event) => setApproved(event.target.checked)}
        />{" "}
        I confirm my own review.
      </label>
      <button
        className="rounded border border-slate-600 px-3 py-2 text-xs disabled:opacity-40"
        disabled={!approved || !rating || busy}
      >
        Save feedback
      </button>
      {status && (
        <p role="status" className="text-xs text-slate-300">
          {status}
        </p>
      )}
    </form>
  );
}
