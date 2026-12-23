import { useEffect, useMemo, useState, type ChangeEvent } from "react";
import { AlertCircle, BarChart3, Upload } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiRequestError } from "../api/client";
import type { AnalysisResponseData } from "../types/api";

interface AnalysisViewProps {
  token: string;
  initialInput: { file?: File; sampleName?: string } | null;
}

export function AnalysisView({ token, initialInput }: AnalysisViewProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sampleName, setSampleName] = useState("gradient");
  const [samplePairs, setSamplePairs] = useState(5000);
  const [seed, setSeed] = useState("42");

  const [selectedChannel, setSelectedChannel] = useState<string>("R");
  const [scatterDirection, setScatterDirection] = useState<"horizontal" | "vertical" | "diagonal">("horizontal");
  const [data, setData] = useState<AnalysisResponseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (initialInput?.file) {
      setSelectedFile(initialInput.file);
      setSampleName("");
    } else if (initialInput?.sampleName) {
      setSelectedFile(null);
      setSampleName(initialInput.sampleName);
    }
  }, [initialInput]);

  async function runAnalysis() {
    setError(null);
    setLoading(true);
    try {
      const form = new FormData();
      if (selectedFile) {
        form.append("file", selectedFile);
      } else {
        form.append("sample_name", sampleName || "gradient");
      }
      form.append("sample_pairs", String(samplePairs));
      if (seed.trim() !== "") {
        form.append("seed", seed.trim());
      }
      const res = await api.analyze(token, form);
      setData(res);
      const channels = Object.keys(res.original.histograms);
      if (channels.length > 0 && !channels.includes(selectedChannel)) {
        setSelectedChannel(channels[0]);
      }
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Analysis could not be completed.");
    } finally {
      setLoading(false);
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    if (file) {
      setSelectedFile(file);
      setSampleName("");
    }
  }

  // Group 256 histogram bins into 64 clean buckets or render 256 bins directly
  const histogramChartData = useMemo(() => {
    if (!data) return [];
    const origBins = data.original.histograms[selectedChannel] ?? [];
    const gcmBins = data.gcm.histograms[selectedChannel] ?? [];
    const ecbBins = data.ecb.histograms[selectedChannel] ?? [];
    return origBins.map((val, idx) => ({
      bin: idx,
      Original: val,
      GCM: gcmBins[idx] ?? 0,
      ECB: ecbBins[idx] ?? 0,
    }));
  }, [data, selectedChannel]);

  const channelsList = data ? Object.keys(data.original.histograms) : ["R", "G", "B"];

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-bold text-white">Statistical Analysis Dashboard</h2>
        <p className="text-sm text-slate-300">
          Compare Original vs. AES-256-GCM Ciphertext vs. Insecure ECB Baseline across histograms,
          Shannon entropy, adjacent-pixel correlation, and chi-square uniformity.
        </p>
      </header>

      {/* Controls */}
      <div className="grid gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-2 lg:grid-cols-4">
        <div>
          <label htmlFor="analysis-file-input" className="block text-xs font-semibold text-slate-200">
            Image or Sample
          </label>
          <div className="mt-1.5 flex flex-wrap gap-2">
            <label
              htmlFor="analysis-file-input"
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-sky-500"
            >
              <Upload className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              {selectedFile ? selectedFile.name : "Upload Image"}
            </label>
            <input
              id="analysis-file-input"
              type="file"
              accept=".png,.jpg,.jpeg,.bmp,image/png,image/jpeg,image/bmp"
              onChange={handleFileChange}
              className="sr-only"
            />
          </div>
          <select
            aria-label="Synthetic sample for analysis"
            value={selectedFile ? "" : sampleName}
            onChange={(e) => {
              setSelectedFile(null);
              setSampleName(e.target.value);
            }}
            className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="" disabled>
              Using uploaded file
            </option>
            <option value="gradient">Sample: Gradient (512×512)</option>
            <option value="checkerboard">Sample: Checkerboard (512×512)</option>
            <option value="pattern">Sample: Geometric Pattern (512×512)</option>
          </select>
        </div>

        <div>
          <label htmlFor="analysis-sample-pairs" className="block text-xs font-semibold text-slate-200">
            Sampled Pixel Pairs (N)
          </label>
          <input
            id="analysis-sample-pairs"
            type="number"
            min={10}
            max={100000}
            value={samplePairs}
            onChange={(e) => setSamplePairs(Number(e.target.value))}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <p className="mt-1 text-xs text-slate-400">Default: 5,000 pairs per direction</p>
        </div>

        <div>
          <label htmlFor="analysis-seed" className="block text-xs font-semibold text-slate-200">
            Optional Random Seed
          </label>
          <input
            id="analysis-seed"
            type="text"
            value={seed}
            onChange={(e) => setSeed(e.target.value)}
            placeholder="e.g., 42 (or blank)"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
          />
          <p className="mt-1 text-xs text-slate-400">Set seed for reproducible sampling</p>
        </div>

        <div className="flex items-end">
          <button
            type="button"
            disabled={loading}
            onClick={runAnalysis}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            <BarChart3 className="h-4 w-4" aria-hidden="true" />
            {loading ? "Analyzing..." : "Run Statistical Analysis"}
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
          {/* Mandatory Disclaimer (FR-5.6) */}
          <div
            role="note"
            className="flex items-start gap-2.5 rounded-xl border border-sky-700/60 bg-sky-950/40 p-4 text-xs text-sky-100"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
            <div>
              <strong className="font-semibold text-sky-300">Important Disclaimer: </strong>
              {data.disclaimer}
            </div>
          </div>

          {/* Comparison Table (FR-5.5, FR-5.7) */}
          <section className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-sky-300">
              Original vs. AES-256-GCM vs. ECB Baseline ({data.width}×{data.height}×{data.channels}, N=
              {data.sample_pairs})
            </h3>
            <table className="w-full min-w-[640px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-300">
                  <th className="py-2 pr-3">Representation</th>
                  <th className="py-2 px-3">Entropy (bits)</th>
                  <th className="py-2 px-3">Corr H</th>
                  <th className="py-2 px-3">Corr V</th>
                  <th className="py-2 px-3">Corr D</th>
                  <th className="py-2 px-3">Chi-Square (df=255)</th>
                  <th className="py-2 px-3">p-value</th>
                  <th className="py-2 pl-3">Indicative Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono">
                {data.comparison_table.map((row) => {
                  const consistent = row.assessment === "consistent with random data";
                  return (
                    <tr key={row.representation} className="text-slate-100">
                      <td className="py-2.5 pr-3 font-sans font-semibold">{row.representation}</td>
                      <td className="py-2.5 px-3">{row.entropy_overall.toFixed(5)}</td>
                      <td className="py-2.5 px-3">{row.corr_horizontal.toFixed(4)}</td>
                      <td className="py-2.5 px-3">{row.corr_vertical.toFixed(4)}</td>
                      <td className="py-2.5 px-3">{row.corr_diagonal.toFixed(4)}</td>
                      <td className="py-2.5 px-3">{row.chi_square.toFixed(2)}</td>
                      <td className="py-2.5 px-3">{row.p_value.toFixed(4)}</td>
                      <td className="py-2.5 pl-3 font-sans">
                        <span
                          className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-medium ${
                            consistent
                              ? "bg-emerald-950 text-emerald-300 ring-1 ring-emerald-700/60"
                              : "bg-amber-950 text-amber-300 ring-1 ring-amber-700/60"
                          }`}
                        >
                          {row.assessment}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </section>

          {/* Per-channel Entropy & Chi-Square Cards */}
          <div className="grid gap-4 md:grid-cols-3">
            {[data.original, data.gcm, data.ecb].map((buf) => (
              <div key={buf.label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <h4 className="text-sm font-semibold text-white">{buf.label}</h4>
                <div className="mt-2 space-y-1 text-xs text-slate-300">
                  <p>
                    Overall Entropy:{" "}
                    <span className="font-mono text-sky-300">{buf.entropy_overall.toFixed(5)} / 8.0</span>
                  </p>
                  <p className="font-mono text-slate-400">
                    Per-channel:{" "}
                    {Object.entries(buf.entropy_per_channel)
                      .map(([k, v]) => `${k}=${v.toFixed(4)}`)
                      .join(" • ")}
                  </p>
                  <p>
                    Chi-Square:{" "}
                    <span className="font-mono text-slate-100">
                      {buf.chi_square.statistic.toFixed(2)} (crit 293.25)
                    </span>
                  </p>
                  <p>
                    Uniformity (α=0.05):{" "}
                    <span
                      className={
                        buf.chi_square.consistent_with_uniform ? "text-emerald-300" : "text-amber-300"
                      }
                    >
                      {buf.chi_square.consistent_with_uniform ? "Consistent" : "Inconsistent"}
                    </span>
                  </p>
                </div>
              </div>
            ))}
          </div>

          {/* 256-bin Histogram Comparison (FR-5.1) */}
          <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
                256-Bin Pixel Intensity Histogram (Channel: {selectedChannel})
              </h3>
              <div className="flex gap-1.5">
                {channelsList.map((ch) => (
                  <button
                    key={ch}
                    type="button"
                    onClick={() => setSelectedChannel(ch)}
                    className={`rounded-md px-3 py-1 text-xs font-semibold ${
                      selectedChannel === ch
                        ? "bg-sky-600 text-white"
                        : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                    }`}
                  >
                    {ch}
                  </button>
                ))}
              </div>
            </div>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={histogramChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bin" stroke="#94a3b8" tick={{ fontSize: 11 }} />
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
                  <Area type="monotone" dataKey="Original" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.22} />
                  <Area type="monotone" dataKey="GCM" stroke="#10b981" fill="#10b981" fillOpacity={0.22} />
                  <Area type="monotone" dataKey="ECB" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.15} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Adjacent-Pixel Correlation Scatter Plots (FR-5.3) */}
          <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
                Adjacent-Pixel Correlation Scatter ({scatterDirection})
              </h3>
              <div className="flex gap-1.5">
                {(["horizontal", "vertical", "diagonal"] as const).map((dir) => (
                  <button
                    key={dir}
                    type="button"
                    onClick={() => setScatterDirection(dir)}
                    className={`rounded-md px-3 py-1 text-xs font-semibold capitalize ${
                      scatterDirection === dir
                        ? "bg-sky-600 text-white"
                        : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                    }`}
                  >
                    {dir}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-3">
              {[
                { stats: data.original, color: "#f59e0b" },
                { stats: data.gcm, color: "#10b981" },
                { stats: data.ecb, color: "#38bdf8" },
              ].map(({ stats, color }) => (
                <div key={stats.label} className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                  <div className="mb-2 flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-200">{stats.label}</span>
                    <span className="font-mono text-slate-300">
                      r = {stats.correlation[scatterDirection].toFixed(4)}
                    </span>
                  </div>
                  <div className="h-56 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ScatterChart>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis type="number" dataKey="x" domain={[0, 255]} stroke="#94a3b8" tick={{ fontSize: 10 }} />
                        <YAxis type="number" dataKey="y" domain={[0, 255]} stroke="#94a3b8" tick={{ fontSize: 10 }} />
                        <Tooltip
                          cursor={{ strokeDasharray: "3 3" }}
                          contentStyle={{
                            backgroundColor: "#0f172a",
                            borderColor: "#334155",
                            color: "#f8fafc",
                            fontSize: "11px",
                          }}
                        />
                        <Scatter data={stats.scatter[scatterDirection]} fill={color} />
                      </ScatterChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
