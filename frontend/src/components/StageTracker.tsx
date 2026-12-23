import { CheckCircle2, Circle, Clock, Loader2, XCircle } from "lucide-react";
import type { ProcessingStage } from "../types/api";

interface StageTrackerProps {
  title: string;
  stages: ProcessingStage[];
}

export function StageTracker({ title, stages }: StageTrackerProps) {
  if (stages.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-sm text-slate-300">
        Processing details are not available for this operation yet.
      </div>
    );
  }

  return (
    <section aria-label={title} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-300">{title}</h3>
        <span className="text-xs text-slate-400">No secret keys or passwords displayed</span>
      </div>
      <ol className="space-y-2.5">
        {stages.map((stage, idx) => {
          const isDone = stage.status === "done";
          const isFailed = stage.status === "failed";
          const isRunning = stage.status === "running";

          return (
            <li
              key={stage.name}
              className={`rounded-lg border px-3 py-2.5 transition-colors ${
                isFailed
                  ? "border-rose-700/70 bg-rose-950/40"
                  : isDone
                    ? "border-emerald-800/60 bg-emerald-950/20"
                    : isRunning
                      ? "border-sky-700/70 bg-sky-950/30"
                      : "border-slate-800 bg-slate-950/50"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  {isDone && <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />}
                  {isFailed && <XCircle className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />}
                  {isRunning && <Loader2 className="h-4 w-4 shrink-0 animate-spin text-sky-400" aria-hidden="true" />}
                  {stage.status === "pending" && <Circle className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />}
                  <span className="font-mono text-sm font-semibold text-slate-100">
                    {idx + 1}. {stage.name}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                      isFailed
                        ? "bg-rose-900/70 text-rose-200"
                        : isDone
                          ? "bg-emerald-900/60 text-emerald-200"
                          : isRunning
                            ? "bg-sky-900/60 text-sky-200"
                            : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {stage.status}
                  </span>
                </div>
                <span className="inline-flex items-center gap-1 font-mono text-xs text-slate-300">
                  <Clock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                  {stage.duration_ms.toFixed(2)} ms
                </span>
              </div>
              {stage.help_text && (
                <p className="mt-1 text-xs text-slate-300">{stage.help_text}</p>
              )}
              {stage.detail && (
                <p className="mt-1 font-mono text-xs text-sky-200/90">{stage.detail}</p>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
