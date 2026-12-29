import { useEffect, useState } from "react";
import { BookOpenCheck } from "lucide-react";
import {
  prioritySchema,
  reviewStatusSchema,
  testOutcomeSchema,
} from "@appsec/shared";
import type { AiAssessment, Evaluation, MemoryEntry } from "@appsec/shared";
import type { Finding } from "../../lib/audit";
import { EvaluationDashboard } from "./EvaluationDashboard";
import { memoryApi } from "../../lib/audit";

const field =
  "w-full rounded-lg border border-slate-700 bg-[#101419] px-3 py-2 text-sm";
const button =
  "rounded-lg bg-teal-300 px-3 py-2 text-sm font-semibold text-slate-900 hover:bg-teal-200 disabled:opacity-40";
const secondary =
  "rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800 disabled:opacity-40";
const percent = (value: number | null) =>
  value === null ? "—" : `${(value * 100).toFixed(1)}%`;
const priorities = ["urgent", "high", "normal", "low", "unknown"] as const;

export function MemoryPanel({
  projectId,
  scanId,
  findings,
  revision,
  onReview,
  initialFindingId,
}: {
  initialFindingId?: string;
  projectId: string;
  scanId: string;
  findings: Finding[];
  revision: number;
  onReview: (id: string, verdict: Finding["reviewStatus"]) => void;
}) {
  const [entries, setEntries] = useState<MemoryEntry[]>([]);
  const [evaluation, setEvaluation] = useState<Evaluation | null>(null);
  const [selected, setSelected] = useState(initialFindingId ?? "");
  const [kind, setKind] = useState<"review" | "test" | "note">("review");
  const [verdict, setVerdict] = useState<Finding["reviewStatus"]>("confirmed");
  const [expectedPriority, setExpectedPriority] = useState<
    AiAssessment["priority"] | ""
  >("");
  const [outcome, setOutcome] = useState<"passed" | "failed" | "inconclusive">(
    "inconclusive",
  );
  const [note, setNote] = useState("");
  const [remember, setRemember] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [offset, setOffset] = useState(0);
  const findingId = findings.some((finding) => finding.id === selected)
    ? selected
    : (findings[0]?.id ?? "");
  const currentFinding = findings.find((finding) => finding.id === findingId);

  useEffect(() => {
    let disposed = false;
    Promise.all([
      memoryApi.entries(projectId, offset),
      memoryApi.evaluation(projectId),
    ])
      .then(([rows, metrics]) => {
        if (!disposed) {
          setEntries(rows);
          setEvaluation(metrics);
        }
      })
      .catch((reason) => {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "Memory unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [projectId, offset, refresh, revision]);

  async function perform(
    action: () => Promise<MemoryEntry>,
    updateReview = false,
  ) {
    setBusy(true);
    setError("");
    try {
      const saved = await action();
      if (
        updateReview &&
        saved.kind === "finding_review" &&
        saved.findingId &&
        saved.verdict
      )
        onReview(saved.findingId, saved.verdict);
      setRefresh((value) => value + 1);
      setOffset(0);
      setNote("");
      setRemember(false);
      setAcknowledged(false);
    } catch (reason) {
      setError(
        reason instanceof Error ? reason.message : "Could not save memory",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="mt-6 space-y-4 rounded-xl border border-slate-800 bg-[#171e27] p-5">
      <h3 className="flex items-center gap-2 font-semibold">
        <BookOpenCheck size={19} /> Human review & knowledge base
      </h3>
      <p className="text-xs text-slate-400">
        Human observations remain separate from scanner results and AI
        suggestions. Approved structured labels may be reused for matching
        findings. Notes remain local.
      </p>
      {error && (
        <p
          role="alert"
          className="rounded border border-red-800 p-2 text-sm text-red-300"
        >
          {error}
        </p>
      )}
      <form
        className="space-y-3 rounded-lg border border-slate-700 p-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (!acknowledged || (kind !== "note" && !findingId)) return;
          const common = { note, remember, acknowledged: true as const };
          if (kind === "review")
            void perform(
              () =>
                memoryApi.review({
                  ...common,
                  scanId,
                  findingId,
                  verdict,
                  expectedPriority: expectedPriority || null,
                }),
              true,
            );
          if (kind === "test")
            void perform(() =>
              memoryApi.test({ ...common, scanId, findingId, outcome }),
            );
          if (kind === "note")
            void perform(() =>
              memoryApi.note({ ...common, projectId, remember: false }),
            );
        }}
      >
        <label className="block text-sm">
          Observation type
          <select
            className={field}
            value={kind}
            onChange={(event) =>
              setKind(
                event.target.value === "test"
                  ? "test"
                  : event.target.value === "note"
                    ? "note"
                    : "review",
              )
            }
          >
            <option value="review">Finding verdict</option>
            <option value="test">Manual test outcome</option>
            <option value="note">Project note</option>
          </select>
        </label>
        {kind !== "note" && (
          <>
            <label className="block text-sm">
              Finding
              <select
                className={field}
                value={findingId}
                onChange={(event) => setSelected(event.target.value)}
              >
                {findings.map((finding) => (
                  <option key={finding.id} value={finding.id}>
                    {finding.title} · {finding.ruleId}
                  </option>
                ))}
              </select>
            </label>
            {currentFinding && (
              <p className="text-xs text-slate-400">
                Current verdict: {currentFinding.reviewStatus}
              </p>
            )}
          </>
        )}
        {kind === "review" && (
          <>
            <label className="block text-sm">
              Human verdict
              <select
                className={field}
                value={verdict}
                onChange={(event) =>
                  setVerdict(reviewStatusSchema.parse(event.target.value))
                }
              >
                <option value="confirmed">Confirmed</option>
                <option value="false_positive">False positive</option>
                <option value="unreviewed">Reset to unreviewed</option>
              </select>
            </label>
            <label className="block text-sm">
              Expected priority (optional)
              <select
                className={field}
                value={expectedPriority}
                onChange={(event) =>
                  setExpectedPriority(
                    event.target.value
                      ? prioritySchema.parse(event.target.value)
                      : "",
                  )
                }
              >
                <option value="">Not labeled</option>
                {priorities.map((priority) => (
                  <option key={priority}>{priority}</option>
                ))}
              </select>
            </label>
          </>
        )}
        {kind === "test" && (
          <label className="block text-sm">
            Manually observed outcome
            <select
              className={field}
              value={outcome}
              onChange={(event) =>
                setOutcome(testOutcomeSchema.parse(event.target.value))
              }
            >
              <option value="passed">Passed</option>
              <option value="failed">Failed</option>
              <option value="inconclusive">Inconclusive</option>
            </select>
          </label>
        )}
        <label className="block text-sm">
          Human note
          <textarea
            className={field}
            rows={3}
            maxLength={1500}
            value={note}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Describe the reviewed context. Do not paste credentials or source code."
          />
        </label>
        {kind !== "note" && (
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              checked={remember}
              onChange={(event) => setRemember(event.target.checked)}
            />{" "}
            Approve structured labels for future AI memory
          </label>
        )}
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(event) => setAcknowledged(event.target.checked)}
          />{" "}
          I confirm this is my own reviewed observation.
        </label>
        <button
          className={button}
          disabled={
            busy ||
            !acknowledged ||
            (kind === "note" ? !note.trim() : !findingId)
          }
        >
          Save observation
        </button>
      </form>
      <div className="space-y-2">
        <h4 className="font-medium">Project memory history</h4>
        {entries.length === 0 && (
          <p className="text-sm text-slate-400">
            No reviewed observations recorded.
          </p>
        )}
        {entries.map((entry) => (
          <article
            key={entry.id}
            className="rounded border border-slate-700 p-3 text-sm"
          >
            <div className="flex flex-wrap justify-between gap-2">
              <strong>{entry.kind.replaceAll("_", " ")}</strong>
              <span className="text-xs text-slate-400">
                {new Date(entry.createdAt).toLocaleString()}
              </span>
            </div>
            <p className="mt-1 text-slate-400">
              {[
                entry.verdict,
                entry.rating,
                entry.explanationRating && `Explanation: ${entry.explanationRating}`,
                entry.remediationRating && `Suggested fix: ${entry.remediationRating}`,
                entry.applied != null && (entry.applied ? "Suggestion applied" : "Suggestion not applied"),
                entry.retestScanId && entry.observation?.replaceAll("_", " "),
                entry.outcome,
                entry.expectedPriority &&
                  `Expected priority: ${entry.expectedPriority}`,
              ]
                .filter(Boolean)
                .join(" · ") || "Local project note"}
            </p>
            {entry.note && (
              <p className="mt-2 whitespace-pre-wrap break-words">
                {entry.note}
              </p>
            )}
            <p className="mt-2 break-all text-xs text-slate-400">
              Human · {entry.scannerId ?? "Project"} · entry {entry.id}
              {entry.scanId ? ` · scan ${entry.scanId}` : ""}
              {entry.findingId ? ` · finding ${entry.findingId}` : ""}
              {entry.actionId ? ` · AI action ${entry.actionId}` : ""}
              {entry.sourceRevision ? ` · commit ${entry.sourceRevision}` : ""}
            </p>
            <p className="mt-1 text-xs text-teal-300">
              {entry.revokedAt
                ? "Memory revoked"
                : entry.remembered
                  ? "Approved for reuse"
                  : "Local history only"}
            </p>
            {entry.remembered && !entry.revokedAt && (
              <button
                className={`${secondary} mt-2`}
                disabled={busy}
                onClick={() => void perform(() => memoryApi.revoke(entry.id))}
              >
                Revoke memory reuse
              </button>
            )}
          </article>
        ))}
        <div className="flex gap-2">
          <button
            className={secondary}
            disabled={offset === 0}
            onClick={() => setOffset((value) => Math.max(0, value - 100))}
          >
            Previous
          </button>
          <button
            className={secondary}
            disabled={entries.length < 100}
            onClick={() => setOffset((value) => value + 100)}
          >
            Next
          </button>
        </div>
      </div>
      <div className="space-y-2 border-t border-slate-700 pt-4">
        {evaluation && <EvaluationDashboard key={projectId} evaluation={evaluation}/>}
        <h4 className="font-semibold">AI priority evaluation</h4>
        <p className="text-xs text-slate-400">
          Agreement with explicit human priority labels, grouped by model and
          memory use. Cohorts are observational, not a controlled comparison.
        </p>
        {evaluation && (
          <p className="text-sm text-slate-300">
            {evaluation.labeledActions} labeled assessments ·{" "}
            {evaluation.excludedUnknownLabels} without a usable label
          </p>
        )}
        {evaluation?.groups.map((group) => (
          <div
            key={JSON.stringify([group.provider, group.model, group.memory])}
            className="rounded border border-slate-700 p-3 text-sm"
          >
            <strong>
              {group.provider} · {group.model}
            </strong>
            <p className="text-xs text-slate-400">
              {group.memory
                ? "With reviewed memory"
                : "Without reviewed memory"}{" "}
              · {group.labeled} labels
            </p>
            <div className="mt-2 grid grid-cols-2 gap-2">
              <p>Accuracy: {percent(group.accuracy)}</p>
              <p>Underestimated high / urgent: {group.underestimated}</p>
              <p>Abstained: {group.abstained}</p>
              <p>Coverage: {percent(group.coverage)}</p>
              <p>
                High-priority precision: {percent(group.highPriorityPrecision)}
              </p>
              <p>High-priority recall: {percent(group.highPriorityRecall)}</p>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
