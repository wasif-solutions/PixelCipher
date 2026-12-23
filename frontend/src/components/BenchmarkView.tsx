import { useState } from "react";
import { Gauge } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiRequestError } from "../api/client";
import type { BenchmarkResponseData } from "../types/api";

interface BenchmarkViewProps {
  token: string;
}

const ALL_SIZES = [256, 512, 1024, 2048];

export function BenchmarkView({ token }: BenchmarkViewProps) {
  const [selectedSizes, setSelectedSizes] = useState<number[]>([256, 512, 1024, 2048]);
  const [repetitions, setRepetitions] = useState(5);
  const [data, setData] = useState<BenchmarkResponseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  function toggleSize(size: number) {
    setSelectedSizes((prev) =>
      prev.includes(size) ? prev.filter((s) => s !== size) : [...prev, size].sort((a, b) => a - b)
    );
  }

  async function handleRunBenchmark() {
    setError(null);
    setRunning(true);
    try {
      const res = await api.benchmark(token, selectedSizes, repetitions);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Benchmark failed.");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-bold text-white">Performance Benchmarking</h2>
        <p className="text-sm text-slate-300">
          Measures AES-256-GCM encryption and decryption latency (mean ± SD) and throughput (MB/s)
          across selectable synthetic RGB image sizes.
        </p>
      </header>

      <div className="grid gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-3">
        <div>
          <span className="block text-xs font-semibold text-slate-200">1. Select Synthetic Sizes</span>
          <div className="mt-2 flex flex-wrap gap-2">
            {ALL_SIZES.map((sz) => (
              <button
                key={sz}
                type="button"
                onClick={() => toggleSize(sz)}
                className={`rounded-lg border px-3 py-1.5 font-mono text-xs font-medium ${
                  selectedSizes.includes(sz)
                    ? "border-sky-500 bg-sky-600 text-white"
                    : "border-slate-700 bg-slate-950 text-slate-300"
                }`}
              >
                {sz}×{sz}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label htmlFor="benchmark-reps" className="block text-xs font-semibold text-slate-200">
            2. Repetitions (1–20): <span className="font-mono text-sky-300">{repetitions}</span>
          </label>
          <input
            id="benchmark-reps"
            type="range"
            min={1}
            max={20}
            value={repetitions}
            onChange={(e) => setRepetitions(Number(e.target.value))}
            className="mt-3 w-full accent-sky-500"
          />
        </div>

        <div className="flex items-end">
          <button
            type="button"
            disabled={running}
            onClick={handleRunBenchmark}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            <Gauge className="h-4 w-4" aria-hidden="true" />
            {running ? "Running Benchmark..." : "Run Benchmark"}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-700/70 bg-rose-950/60 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {data && (
        <div className="space-y-6">
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-sky-300">
                Mean Execution Time (ms)
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.results}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <YAxis stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        color: "#f8fafc",
                        fontSize: "12px",
                      }}
                    />
                    <Legend />
                    <Bar dataKey="encrypt_mean_ms" name="Encrypt (ms)" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="decrypt_mean_ms" name="Decrypt (ms)" fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-sky-300">
                Throughput (MB/s)
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.results}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <YAxis stroke="#94a3b8" tick={{ fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        color: "#f8fafc",
                        fontSize: "12px",
                      }}
                    />
                    <Legend />
                    <Bar dataKey="encrypt_throughput_mb_s" name="Encrypt (MB/s)" fill="#a855f7" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="decrypt_throughput_mb_s" name="Decrypt (MB/s)" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>
          </div>

          <section className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-sky-300">
              Benchmark Results Table (Total: {data.total_duration_ms.toFixed(1)} ms)
            </h3>
            <table className="w-full min-w-[600px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-300">
                  <th className="py-2 pr-3">Size</th>
                  <th className="py-2 px-3">Payload (MB)</th>
                  <th className="py-2 px-3">Encrypt (mean ± SD ms)</th>
                  <th className="py-2 px-3">Encrypt Throughput</th>
                  <th className="py-2 px-3">Decrypt (mean ± SD ms)</th>
                  <th className="py-2 pl-3">Decrypt Throughput</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono text-slate-100">
                {data.results.map((r) => (
                  <tr key={r.size}>
                    <td className="py-2.5 pr-3 font-semibold">{r.label}</td>
                    <td className="py-2.5 px-3">{(r.payload_bytes / (1024 * 1024)).toFixed(2)} MB</td>
                    <td className="py-2.5 px-3">
                      {r.encrypt_mean_ms.toFixed(3)} ± {r.encrypt_std_ms.toFixed(3)}
                    </td>
                    <td className="py-2.5 px-3 text-sky-300">{r.encrypt_throughput_mb_s.toFixed(1)} MB/s</td>
                    <td className="py-2.5 px-3">
                      {r.decrypt_mean_ms.toFixed(3)} ± {r.decrypt_std_ms.toFixed(3)}
                    </td>
                    <td className="py-2.5 pl-3 text-emerald-300">{r.decrypt_throughput_mb_s.toFixed(1)} MB/s</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}
    </div>
  );
}
