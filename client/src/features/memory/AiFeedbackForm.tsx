import { useState } from "react";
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
  const [rating, setRating] = useState<"helpful" | "partial" | "incorrect">(
    "helpful",
  );
  const [priority, setPriority] = useState<AiAssessment["priority"] | "">("");
  const [note, setNote] = useState("");
  const [remember, setRemember] = useState(false);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const field = "w-full rounded border border-slate-700 bg-[#101419] p-2";
  return (
    <form
      className="space-y-2 rounded border border-slate-700 p-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!approved) return;
        setBusy(true);
        setStatus("");
        void memoryApi
          .feedback({
            actionId: action.id,
            rating,
            expectedPriority: priority || null,
            note,
            remember,
            acknowledged: true,
          })
          .then(() => {
            setStatus("Human feedback saved.");
            setApproved(false);
            setNote("");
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
      <label className="block text-xs">
        Assessment quality
        <select
          className={field}
          value={rating}
          onChange={(event) =>
            setRating(feedbackRatingSchema.parse(event.target.value))
          }
        >
          <option value="helpful">Helpful</option>
          <option value="partial">Partially correct</option>
          <option value="incorrect">Incorrect</option>
        </select>
      </label>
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
        disabled={!approved || busy}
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
