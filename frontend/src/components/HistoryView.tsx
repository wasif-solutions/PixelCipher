import { useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Download, Eye, RefreshCw, Trash2 } from "lucide-react";
import { api, ApiRequestError, triggerDownload } from "../api/client";
import type { OperationOut, ProcessingStage } from "../types/api";
import { StageTracker } from "./StageTracker";

interface HistoryViewProps {
  token: string;
}

export function HistoryView({ token }: HistoryViewProps) {
  const [items, setItems] = useState<OperationOut[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 10;

  const [selected, setSelected] = useState<OperationOut | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<{ mode: "single"; id: string } | { mode: "all" } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadHistory = useCallback(
    async (targetPage: number) => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.listOperations(token, targetPage, pageSize);
        setItems(res.items);
        setTotal(res.total);
      } catch (err) {
        setError(err instanceof ApiRequestError ? err.message : "Failed to load history.");
      } finally {
        setLoading(false);
      }
    },
    [token]
  );

  useEffect(() => {
    void loadHistory(page);
  }, [loadHistory, page]);

  async function handleDownload(opId: string, fmt: "json" | "html" | "pdf") {
    setError(null);
    try {
      const { blob, filename } = await api.downloadReport(token, opId, fmt);
      triggerDownload(blob, filename);
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Report download failed.");
    }
  }

  async function handleConfirmDelete() {
    if (!confirmTarget) return;
    setError(null);
    setNotice(null);
    try {
      if (confirmTarget.mode === "single") {
        const res = await api.deleteOperation(token, confirmTarget.id);
        setNotice(res.message);
        if (selected?.id === confirmTarget.id) setSelected(null);
        await loadHistory(page);
      } else {
        const res = await api.deleteAllOperations(token, true);
        setNotice(res.message);
        setSelected(null);
        setPage(1);
        await loadHistory(1);
      }
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "History could not be deleted.");
    } finally {
      setConfirmTarget(null);
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const selectedStages = (selected?.details?.stages as ProcessingStage[] | undefined) ?? [];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Operation History &amp; Reports</h2>
          <p className="text-sm text-slate-300">
            Non-sensitive metadata only. Keys, passwords, images, and ciphertext are never stored.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void loadHistory(page)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
          <button
            type="button"
            disabled={total === 0}
            onClick={() => setConfirmTarget({ mode: "all" })}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-700/70 bg-rose-950/60 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-900/70 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Delete All History
          </button>
        </div>
      </header>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-700/70 bg-rose-950/60 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" className="rounded-lg border border-emerald-700/70 bg-emerald-950/50 px-4 py-3 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {/* Confirmation Dialog */}
      {confirmTarget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-dialog-title"
          className="rounded-xl border border-rose-700 bg-slate-900 p-4 shadow-xl"
        >
          <h3 id="delete-dialog-title" className="text-sm font-bold text-rose-300">
            {confirmTarget.mode === "all"
              ? "Confirm Permanent Deletion of All History"
              : "Confirm Permanent Deletion"}
          </h3>
          <p className="mt-1 text-xs text-slate-300">
            {confirmTarget.mode === "all"
              ? `This will permanently remove all ${total} operation record(s) and their linked statistical analysis metrics. Audit logs are retained without operation references.`
              : "This will permanently remove the selected operation and its linked analysis metrics."}
          </p>
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              onClick={() => void handleConfirmDelete()}
              className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500"
            >
              Confirm Delete
            </button>
            <button
              type="button"
              onClick={() => setConfirmTarget(null)}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Table */}
      <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <table className="w-full min-w-[760px] border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-300">
              <th className="py-2 pr-3">Timestamp (UTC)</th>
              <th className="py-2 px-3">Type</th>
              <th className="py-2 px-3">Status</th>
              <th className="py-2 px-3">Dimensions</th>
              <th className="py-2 px-3">Duration</th>
              <th className="py-2 px-3">Report</th>
              <th className="py-2 pl-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80 text-slate-200">
            {loading && items.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-400">
                  Loading operation history...
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-400">
                  No operations recorded yet. Encrypt, decrypt, analyze, tamper-test, or benchmark to populate history.
                </td>
              </tr>
            ) : (
              items.map((op) => (
                <tr key={op.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 font-mono text-slate-300">
                    {new Date(op.created_at).toLocaleString()}
                  </td>
                  <td className="py-2.5 px-3 font-mono font-semibold text-sky-300">{op.op_type}</td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                        op.status === "success"
                          ? "bg-emerald-950 text-emerald-300"
                          : "bg-rose-950 text-rose-300"
                      }`}
                    >
                      {op.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono">
                    {op.width && op.height ? `${op.width}×${op.height}×${op.channels ?? 3}` : "—"}
                  </td>
                  <td className="py-2.5 px-3 font-mono">{op.duration_ms.toFixed(2)} ms</td>
                  <td className="py-2.5 px-3">
                    <div className="flex gap-1">
                      {(["json", "html", "pdf"] as const).map((fmt) => (
                        <button
                          key={fmt}
                          type="button"
                          onClick={() => void handleDownload(op.id, fmt)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] uppercase text-slate-200 hover:border-sky-500"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          {fmt}
                        </button>
                      ))}
                    </div>
                  </td>
                  <td className="py-2.5 pl-3 text-right">
                    <div className="inline-flex gap-1.5">
                      <button
                        type="button"
                        aria-label={`Inspect operation ${op.id}`}
                        onClick={() => setSelected(op)}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 hover:bg-slate-700"
                      >
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        Details
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete operation ${op.id}`}
                        onClick={() => setConfirmTarget({ mode: "single", id: op.id })}
                        className="inline-flex items-center gap-1 rounded border border-rose-800/70 bg-rose-950/60 px-2 py-1 text-xs text-rose-200 hover:bg-rose-900/70"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {/* Pagination */}
        <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3 text-xs text-slate-400">
          <span>
            Showing page {page} of {totalPages} ({total} total record{total === 1 ? "" : "s"})
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-200 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" /> Prev
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-200 disabled:opacity-40"
            >
              Next <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Operation Details Panel */}
      {selected && (
        <section className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-sky-300">
              Operation Details: <code className="font-mono text-slate-200">{selected.id}</code>
            </h3>
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Close
            </button>
          </div>
          <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">Algorithm / Key Source</dt>
              <dd className="font-mono text-slate-100">
                {selected.algorithm} ({selected.key_source})
              </dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">Key Fingerprint</dt>
              <dd className="font-mono text-emerald-300">{selected.key_fingerprint ?? "N/A"}</dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">Nonce (Base64)</dt>
              <dd className="truncate font-mono text-slate-100">{selected.nonce_b64 ?? "N/A"}</dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3 sm:col-span-2 lg:col-span-3">
              <dt className="text-slate-400">SHA-256 Plaintext / Ciphertext</dt>
              <dd className="mt-0.5 break-all font-mono text-slate-200">
                Plain: {selected.sha256_plain ?? "N/A"}
              </dd>
              <dd className="mt-0.5 break-all font-mono text-slate-200">
                Cipher: {selected.sha256_cipher ?? "N/A"}
              </dd>
            </div>
          </dl>

          {selected.analysis_result && (
            <div className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs text-slate-200">
              <p className="font-semibold text-sky-300">Linked Analysis Metrics</p>
              <p className="mt-1 font-mono">
                Entropy: Orig {selected.analysis_result.entropy_orig.toFixed(4)} → GCM{" "}
                {selected.analysis_result.entropy_enc.toFixed(4)} | Chi² ={" "}
                {selected.analysis_result.chi_square.toFixed(2)} (p ={" "}
                {selected.analysis_result.p_value.toFixed(4)})
              </p>
            </div>
          )}

          {selectedStages.length > 0 && (
            <StageTracker title="Recorded Processing Stages" stages={selectedStages} />
          )}
        </section>
      )}
    </div>
  );
}
