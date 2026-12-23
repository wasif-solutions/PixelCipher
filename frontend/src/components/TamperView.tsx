import { useEffect, useState, type ChangeEvent } from "react";
import { CheckCircle2, Eye, EyeOff, FlaskConical, ShieldX, Upload } from "lucide-react";
import { api, ApiRequestError } from "../api/client";
import type { SessionCryptoArtifact, TamperTestResponseData } from "../types/api";
import { StageTracker } from "./StageTracker";

interface TamperViewProps {
  token: string;
  sessionArtifact: SessionCryptoArtifact | null;
}

const TARGETS = [
  { id: "ciphertext", label: "Ciphertext Byte(s)" },
  { id: "tag", label: "GCM Auth Tag" },
  { id: "nonce", label: "96-bit Nonce" },
  { id: "header", label: "Header (AAD width)" },
  { id: "key", label: "Wrong Key / Password" },
] as const;

export function TamperView({ token, sessionArtifact }: TamperViewProps) {
  const [pkgFile, setPkgFile] = useState<File | null>(null);
  const [keyMode, setKeyMode] = useState<"key" | "password">("key");
  const [keyValue, setKeyValue] = useState("");
  const [password, setPassword] = useState("");
  const [showSecret, setShowSecret] = useState(false);
  const [target, setTarget] = useState<(typeof TARGETS)[number]["id"]>("ciphertext");
  const [flipBytes, setFlipBytes] = useState(1);

  const [result, setResult] = useState<TamperTestResponseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    if (sessionArtifact) {
      setPkgFile(
        new File([sessionArtifact.pxcBytes], sessionArtifact.pxcFilename, {
          type: "application/octet-stream",
        })
      );
      if (sessionArtifact.keyOption === "password") {
        setKeyMode("password");
        setPassword(sessionArtifact.keyOrPassword);
        setKeyValue("");
      } else {
        setKeyMode("key");
        setKeyValue(sessionArtifact.keyOrPassword);
        setPassword("");
      }
      setResult(null);
      setError(null);
    }
  }, [sessionArtifact]);

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    if (file) {
      setPkgFile(file);
      setResult(null);
    }
  }

  async function handleRunTamper() {
    setError(null);
    setResult(null);

    if (!pkgFile) {
      setError("Please encrypt an image or upload a .pxc package first.");
      return;
    }

    setRunning(true);
    try {
      const form = new FormData();
      form.append("package", pkgFile);
      form.append("target", target);
      form.append("flip_bytes", String(flipBytes));
      if (keyMode === "key") {
        form.append("key_value", keyValue);
      } else {
        form.append("password", password);
      }
      const res = await api.tamperTest(token, form);
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Tamper test could not run.");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-bold text-white">Tamper &amp; Failure Scenario Demonstration</h2>
        <p className="text-sm text-slate-300">
          Tests an isolated in-memory copy with targeted modifications alongside the unmodified
          reference package. Your original package is never altered.
        </p>
      </header>

      <div className="grid gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 md:grid-cols-2 lg:grid-cols-4">
        <div>
          <label htmlFor="tamper-pkg-input" className="block text-xs font-semibold text-slate-200">
            1. Package (.pxc)
          </label>
          <label
            htmlFor="tamper-pkg-input"
            className="mt-1.5 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-100 hover:border-sky-500"
          >
            <Upload className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            {pkgFile ? pkgFile.name : "Upload .pxc"}
          </label>
          <input
            id="tamper-pkg-input"
            type="file"
            accept=".pxc,application/octet-stream"
            onChange={handleFileChange}
            className="sr-only"
          />
        </div>

        <div>
          <span className="block text-xs font-semibold text-slate-200">2. Key / Passphrase</span>
          <div className="mt-1.5 flex gap-1">
            <button
              type="button"
              onClick={() => setKeyMode("key")}
              className={`flex-1 rounded border py-1 text-xs ${
                keyMode === "key" ? "border-sky-500 bg-sky-600 text-white" : "border-slate-700 bg-slate-950 text-slate-300"
              }`}
            >
              Key
            </button>
            <button
              type="button"
              onClick={() => setKeyMode("password")}
              className={`flex-1 rounded border py-1 text-xs ${
                keyMode === "password" ? "border-sky-500 bg-sky-600 text-white" : "border-slate-700 bg-slate-950 text-slate-300"
              }`}
            >
              Password
            </button>
          </div>
          <div className="relative mt-1.5">
            <input
              type={showSecret ? "text" : "password"}
              aria-label="Key or password for tamper test"
              value={keyMode === "key" ? keyValue : password}
              onChange={(e) =>
                keyMode === "key" ? setKeyValue(e.target.value) : setPassword(e.target.value)
              }
              placeholder={keyMode === "key" ? "256-bit key" : "Passphrase"}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-8 pl-2.5 font-mono text-xs text-slate-100"
            />
            <button
              type="button"
              aria-label={showSecret ? "Hide secret" : "Reveal secret"}
              onClick={() => setShowSecret((v) => !v)}
              className="absolute top-1.5 right-2 text-slate-400"
            >
              {showSecret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            </button>
          </div>
        </div>

        <div>
          <label htmlFor="tamper-target-select" className="block text-xs font-semibold text-slate-200">
            3. Modification Target
          </label>
          <select
            id="tamper-target-select"
            value={target}
            onChange={(e) => setTarget(e.target.value as (typeof TARGETS)[number]["id"])}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
          >
            {TARGETS.map((t) => (
              <option key={t.id} value={t.id}>
                {t.label}
              </option>
            ))}
          </select>

          <label htmlFor="tamper-flip-bytes" className="mt-2 block text-xs text-slate-400">
            Bytes to flip: <span className="font-mono text-slate-200">{flipBytes}</span>
          </label>
          <input
            id="tamper-flip-bytes"
            type="range"
            min={1}
            max={16}
            value={flipBytes}
            onChange={(e) => setFlipBytes(Number(e.target.value))}
            className="w-full accent-sky-500"
          />
        </div>

        <div className="flex items-end">
          <button
            type="button"
            disabled={running}
            onClick={handleRunTamper}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-amber-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-amber-500 disabled:opacity-50"
          >
            <FlaskConical className="h-4 w-4" aria-hidden="true" />
            {running ? "Running Test..." : "Run Tamper Test"}
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-700/70 bg-rose-950/60 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {result && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/80 px-4 py-3 text-xs text-slate-200">
            <span>
              <strong>Statement:</strong> {result.no_plaintext_statement}
            </span>
            <span className="rounded-full bg-emerald-950 px-2.5 py-1 text-emerald-300 ring-1 ring-emerald-700/60">
              Original package untouched: {result.original_untouched ? "Yes" : "No"}
            </span>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Unmodified Reference (Success) */}
            <section className="space-y-4 rounded-2xl border border-emerald-700/60 bg-slate-900/80 p-5">
              <div className="flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-base font-bold text-emerald-300">
                  <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                  {result.unmodified_reference.label}
                </h3>
                <span className="rounded-full bg-emerald-950 px-2.5 py-0.5 font-mono text-xs text-emerald-300">
                  HTTP {result.unmodified_reference.status_code}
                </span>
              </div>
              <p className="text-sm text-slate-200">{result.unmodified_reference.message}</p>
              {result.unmodified_reference.recovered_png_data_url && (
                <div className="flex justify-center rounded-xl border border-slate-800 bg-slate-950 p-3">
                  <img
                    src={result.unmodified_reference.recovered_png_data_url}
                    alt="Successful reference decrypted image"
                    className="max-h-44 rounded object-contain"
                  />
                </div>
              )}
              <StageTracker title="Reference Stages" stages={result.unmodified_reference.stages} />
            </section>

            {/* Tampered Case (Rejected) */}
            <section className="space-y-4 rounded-2xl border border-rose-700/70 bg-slate-900/80 p-5">
              <div className="flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-base font-bold text-rose-300">
                  <ShieldX className="h-5 w-5" aria-hidden="true" />
                  {result.tampered_case.label}
                </h3>
                <span className="rounded-full bg-rose-950 px-2.5 py-0.5 font-mono text-xs text-rose-300">
                  HTTP {result.tampered_case.status_code}
                </span>
              </div>
              <p className="text-sm font-medium text-rose-200">{result.tampered_case.message}</p>
              <div className="flex h-44 items-center justify-center rounded-xl border border-dashed border-rose-800/70 bg-rose-950/20 p-4 text-center text-xs text-rose-200">
                Plaintext released: <strong>{result.tampered_case.plaintext_released ? "Yes" : "No"}</strong>
                <br />
                Failure category: <code className="ml-1 font-mono">{result.tampered_case.failure_reason}</code>
              </div>
              <StageTracker title="Tampered Run Stages" stages={result.tampered_case.stages} />
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
