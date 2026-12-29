import { useEffect, useState } from "react";
import { Bot, LockKeyhole } from "lucide-react";
import { aiApi } from "../../lib/audit";
import type { Finding } from "../../lib/audit";
import type { AiAction, AiProviderId } from "@appsec/shared";
import { AiFeedbackForm } from "../memory/AiFeedbackForm";

type Settings = Awaited<ReturnType<typeof aiApi.settings>>;
type Usage = Awaited<ReturnType<typeof aiApi.usage>>;
const button =
  "rounded-lg bg-teal-300 px-3 py-2 text-sm font-semibold text-slate-900 hover:bg-teal-200 disabled:opacity-40";
const secondary =
  "rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-40";
const money = (micros: number) => `$${(micros / 1000000).toFixed(6)}`;

function ActionCard({
  action,
  finding,
  busy,
  perform,
  hasChild,
  onFeedback,
}: {
  action: AiAction;
  finding: Finding | undefined;
  busy: boolean;
  perform: (operation: () => Promise<AiAction>) => void;
  hasChild: boolean;
  onFeedback: () => void;
}) {
  const [cloud, setCloud] = useState(false);
  const [paid, setPaid] = useState(false);
  const external = action.provider === "openai";
  return (
    <article className="space-y-3 rounded-lg border border-slate-700 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-semibold">
          {finding?.title ?? "Finding assessment"}
        </p>
        <p className="text-xs capitalize text-teal-300">{action.status}</p>
      </div>
      <p className="text-xs text-slate-400">
        {action.experiment && <strong className="text-teal-300">A/B {action.experiment.pairId.slice(0,8)} · {action.experiment.side === "memory" ? "Historical memory" : "Baseline"} · </strong>}
        {action.provider} · {action.model}{" "}
        {action.tool ? `· approved tool: ${action.tool}` : ""}
        {action.memoryEntryIds.length
          ? ` · ${action.memoryEntryIds.length} reviewed memory entries`
          : ""}
      </p>
      {action.memoryEntryIds.length > 0 && (
        <details className="text-xs text-slate-400">
          <summary>Local memory provenance</summary>
          {action.memoryEntryIds.map((id) => (
            <p key={id} className="break-all">
              {id}
            </p>
          ))}
        </details>
      )}
      <details className="text-xs text-slate-300">
        <summary className="cursor-pointer">
          Review metadata sent to the model
        </summary>
        <pre className="mt-2 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded bg-[#101419] p-3">
          {JSON.stringify(JSON.parse(action.context), null, 2)}
        </pre>
      </details>
      <p className="text-xs text-slate-400">
        {action.inputTokens === null
          ? `Reserved input estimate: ${action.estimatedInputTokens}; max output: ${action.maxOutputTokens}`
          : `Input: ${action.inputTokens}; output: ${action.outputTokens}`}{" "}
        · Estimated cost{" "}
        {money(action.estimatedCostMicros ?? action.reservedCostMicros)}
      </p>
      {action.status === "pending" && (
        <div className="space-y-2 border-t border-slate-700 pt-3">
          {external && (
            <>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={cloud}
                  onChange={(event) => setCloud(event.target.checked)}
                />{" "}
                I approve sending the previewed scanner metadata to OpenAI.
              </label>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={paid}
                  onChange={(event) => setPaid(event.target.checked)}
                />{" "}
                I approve paid API usage within the configured estimated budget.
              </label>
            </>
          )}
          {!external && (
            <p className="text-sm text-slate-400">
              Approve inference through the local Ollama server.
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <button
              className={button}
              disabled={busy || (external && (!cloud || !paid))}
              onClick={() =>
                perform(() => aiApi.approve(action.id, cloud, paid))
              }
            >
              Approve AI request
            </button>
            <button
              className={secondary}
              disabled={busy}
              onClick={() => perform(() => aiApi.reject(action.id))}
            >
              Reject
            </button>
          </div>
        </div>
      )}
      {action.status === "running" && (
        <p role="status" className="text-sm text-teal-300">
          Waiting for model response…
        </p>
      )}
      {action.safeError && (
        <p className="text-sm text-red-300">{action.safeError}</p>
      )}
      {action.result && (
        <div className="space-y-3 border-t border-slate-700 pt-3 text-sm">
          <p className="text-teal-300">
            AI suggestion · priority: {action.result.priority}
          </p>
          <div>
            <h4 className="font-medium">Explanation</h4>
            <p className="whitespace-pre-wrap break-word text-slate-300">
              {action.result.explanation}
            </p>
          </div>
          <div>
            <h4 className="font-medium">Suggested remediation</h4>
            <p className="whitespace-pre-wrap break-word text-slate-300">
              {action.result.remediation}
            </p>
          </div>
          <div>
            <h4 className="font-medium">Limitations</h4>
            <p className="whitespace-pre-wrap break-word text-slate-400">
              {action.result.limitations}
            </p>
          </div>
          {!action.experiment && action.result.requestedTool && !hasChild && !action.parentId && (
            <div className="rounded border border-slate-700 p-3">
              <p className="mb-2">
                <strong>Suggested local tool:</strong>{" "}
                {action.result.requestedTool === "scan_summary"
                  ? "Aggregate severity counts for this scan"
                  : "Aggregate counts for matching findings in this scan"}
                . A separate request approval is required to send the result to
                the AI provider.
              </p>
              <button
                className={secondary}
                disabled={busy}
                onClick={() =>
                  perform(() =>
                    aiApi.tool(action.id, action.result!.requestedTool!),
                  )
                }
              >
                Approve read-only tool
              </button>
            </div>
          )}
          {!action.experiment && <AiFeedbackForm action={action} onSaved={onFeedback} />}
        </div>
      )}
    </article>
  );
}

export function AiPanel({
  scanId,
  findings,
  initialFindingId,
}: {
  scanId: string;
  findings: Finding[];
  initialFindingId?: string;
}) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [actions, setActions] = useState<AiAction[]>([]);
  const [findingId, setFindingId] = useState(initialFindingId ?? "");
  const [provider, setProvider] = useState<AiProviderId>("ollama");
  const [useMemory, setUseMemory] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const running = actions.some((action) => action.status === "running");

  useEffect(() => {
    let disposed = false;
    const load = async () => {
      try {
        const [config, rows, totals] = await Promise.all([
          aiApi.settings(),
          aiApi.actions(scanId),
          aiApi.usage(scanId),
        ]);
        if (disposed) return;
        setSettings(config);
        setActions(rows);
        setUsage(totals);
        setProvider((current) =>
          config.providers.some((item) => item.id === current && item.available)
            ? current
            : config.providers.find((item) => item.available)?.id ?? current,
        );
      } catch (reason) {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "AI data unavailable",
          );
      }
    };
    void load();
    const timer = running ? setInterval(() => void load(), 1500) : undefined;
    return () => {
      disposed = true;
      clearInterval(timer);
    };
  }, [scanId, refresh, running]);

  function perform(operation: () => Promise<AiAction>) {
    setBusy(true);
    setError("");
    void operation()
      .then((action) => {
        setActions((previous) => [
          action,
          ...previous.filter((item) => item.id !== action.id),
        ]);
        setRefresh((value) => value + 1);
      })
      .catch((reason) =>
        setError(
          reason instanceof Error ? reason.message : "AI request failed",
        ),
      )
      .finally(() => setBusy(false));
  }
  const selectedFinding = findings.some((finding) => finding.id === findingId)
    ? findingId
    : findings[0]?.id ?? "";
  const available = settings?.providers.filter((item) => item.available) ?? [];
  const total = (rows: Usage["scan"] = []) =>
    rows.reduce(
      (sum, item) => ({
        tokens: sum.tokens + item.chargedTokens,
        cost: sum.cost + item.costMicros,
        unknown: sum.unknown + item.unknownCalls,
      }),
      { tokens: 0, cost: 0, unknown: 0 },
    );
  const scanUsage = total(usage?.scan);
  const dayUsage = total(usage?.today);
  return (
    <section className="mt-6 space-y-4 rounded-xl border border-slate-800 bg-[#171e27] p-5">
      <h3 className="flex items-center gap-2 font-semibold">
        <Bot size={19} /> AI assistant{" "}
        <span className="text-xs font-normal text-slate-400">Optional</span>
      </h3>
      <p className="flex items-start gap-2 text-xs text-slate-400">
        <LockKeyhole size={16} /> Limited to sanitized finding metadata. Source
        files, secret values and command execution are excluded. Each request
        requires approval.
      </p>
      {error && (
        <p
          role="alert"
          className="rounded border border-red-800 p-2 text-sm text-red-300"
        >
          {error}
        </p>
      )}
      {settings && (
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="rounded border border-slate-700 p-3">
            <p className="text-xs text-slate-400">Scan token budget</p>
            <p className="font-semibold">
              {scanUsage.tokens.toLocaleString()} /{" "}
              {settings.perScanTokens.toLocaleString()}
            </p>
          </div>
          <div className="rounded border border-slate-700 p-3">
            <p className="text-xs text-slate-400">Today (UTC), estimated</p>
            <p className="font-semibold">
              {money(dayUsage.cost)} / {money(settings.dailyCostMicros)}
            </p>
            <p className="text-xs text-slate-400">
              {dayUsage.tokens.toLocaleString()} /{" "}
              {settings.dailyTokens.toLocaleString()} tokens
            </p>
          </div>
        </div>
      )}
      {usage && (
        <div className="space-y-1 text-xs text-slate-400">
          {usage.scan.map((row) => (
            <p key={`${row.provider}:${row.model}`}>
              {row.provider} · {row.model}: {row.actualInput} input /{" "}
              {row.actualOutput} output · {money(row.costMicros)}
              {row.unknownCalls
                ? ` · ${row.unknownCalls} reserved or unknown calls`
                : ""}
            </p>
          ))}
        </div>
      )}
      {settings &&
        settings.providers.some((item) => item.model && !item.available) && (
          <div className="flex flex-wrap items-center gap-3 rounded border border-slate-700 p-3 text-sm text-slate-400">
            {settings.providers
              .filter((item) => item.model && !item.available)
              .map((item) => (
                <p key={item.id}>
                  {item.id} · {item.model}: {item.reason ?? "Unavailable"}
                </p>
              ))}
            <button
              type="button"
              className={secondary}
              onClick={() => setRefresh((value) => value + 1)}
            >
              Check availability
            </button>
          </div>
        )}
      {settings &&
        available.length === 0 &&
        settings.providers.every((item) => !item.model) && (
          <p className="text-sm text-slate-400">
            Configure OpenAI or local Ollama on the server to enable
            assessments.
          </p>
        )}
      {available.length > 0 && findings.length > 0 && (
        <form
          className="grid gap-3 sm:grid-cols-[1fr_auto]"
          onSubmit={(event) => {
            event.preventDefault();
            if (selectedFinding)
              perform(() =>
                aiApi.draft(scanId, selectedFinding, provider, useMemory),
              );
          }}
        >
          <label className="text-sm">
            Finding
            <select
              className="mt-1 w-full rounded border border-slate-700 bg-[#101419] p-2"
              value={selectedFinding}
              onChange={(event) => setFindingId(event.target.value)}
            >
              {findings.map((finding) => (
                <option key={finding.id} value={finding.id}>
                  {finding.title} · {finding.ruleId}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            Provider
            <select
              className="mt-1 w-full rounded border border-slate-700 bg-[#101419] p-2"
              value={provider}
              onChange={(event) =>
                setProvider(
                  event.target.value === "openai" ? "openai" : "ollama",
                )
              }
            >
              {available.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.id} · {item.model}
                </option>
              ))}
            </select>
          </label>
          <label className="flex items-start gap-2 text-sm sm:col-span-2">
            <input
              type="checkbox"
              checked={useMemory}
              onChange={(event) => setUseMemory(event.target.checked)}
            />{" "}
            Include approved matching human memory in the next draft (structured
            labels only)
          </label>
          {findings.find((finding) => finding.id === selectedFinding)?.zap && (
            <p className="text-xs text-slate-400 sm:col-span-2">
              The draft includes the ZAP rule, recorded scanner metadata and
              static remediation guidance. Review the proposed configuration or
              code changes against your application.
            </p>
          )}
          <button
            className={`${button} sm:col-span-2`}
            disabled={busy || running}
          >
            {findings.find((finding) => finding.id === selectedFinding)?.zap
              ? "Prepare AI fix proposal"
              : "Prepare assessment for review"}
          </button>
        </form>
      )}
      {actions.map((action) => (
        <ActionCard
          key={action.id}
          action={action}
          finding={findings.find((finding) => finding.id === action.findingId)}
          busy={busy || running}
          perform={perform}
          hasChild={actions.some((item) => item.parentId === action.id)}
          onFeedback={() => setRefresh((value) => value + 1)}
        />
      ))}
    </section>
  );
}
