import { useEffect, useState, type ChangeEvent } from "react";
import { CheckCircle2, Download, Eye, EyeOff, ShieldCheck, ShieldX, Unlock, Upload } from "lucide-react";
import { api, ApiRequestError, triggerDownload } from "../api/client";
import type { DecryptResponseData, ProcessingStage, SessionCryptoArtifact } from "../types/api";
import { StageTracker } from "./StageTracker";

interface DecryptViewProps {
  token: string;
  sessionArtifact: SessionCryptoArtifact | null;
}

export function DecryptView({ token, sessionArtifact }: DecryptViewProps) {
  const [pkgFile, setPkgFile] = useState<File | null>(null);
  const [keyMode, setKeyMode] = useState<"key" | "password">("key");
  const [keyValue, setKeyValue] = useState("");
  const [password, setPassword] = useState("");
  const [showSecret, setShowSecret] = useState(false);

  const [stages, setStages] = useState<ProcessingStage[]>([]);
  const [result, setResult] = useState<DecryptResponseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decrypting, setDecrypting] = useState(false);

  useEffect(() => {
    if (sessionArtifact) {
      const file = new File([sessionArtifact.pxcBytes], sessionArtifact.pxcFilename, {
        type: "application/octet-stream",
      });
      setPkgFile(file);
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
      setStages([]);
    }
  }, [sessionArtifact]);

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    if (file) {
      setPkgFile(file);
      setResult(null);
      setError(null);
    }
  }

  async function handleDecrypt() {
    setError(null);
    setResult(null);

    if (!pkgFile) {
      setError("Please upload a .pxc encrypted package first.");
      return;
    }

    setDecrypting(true);
    try {
      const form = new FormData();
      form.append("package", pkgFile);
      if (keyMode === "key") {
        form.append("key_value", keyValue);
      } else {
        form.append("password", password);
      }
      const res = await api.decrypt(token, form);
      setResult(res);
      setStages(res.stages);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        setError(err.message);
        if (err.stages) {
          setStages(err.stages);
        }
      } else {
        setError("Decryption failed.");
      }
    } finally {
      setDecrypting(false);
    }
  }

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-bold text-white">Authenticated Decryption &amp; Integrity Verification</h2>
        <p className="text-sm text-slate-300">
          Upload a <code className="font-mono text-sky-300">.pxc</code> package and provide the matching
          256-bit key or passphrase. No plaintext is released if authentication fails.
        </p>
      </header>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <label htmlFor="decrypt-pkg-input" className="block text-sm font-semibold text-slate-100">
              1. Encrypted Package (.pxc)
            </label>
            <div className="mt-2 flex flex-wrap items-center gap-3">
              <label
                htmlFor="decrypt-pkg-input"
                className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm font-medium text-slate-100 transition hover:border-sky-500"
              >
                <Upload className="h-4 w-4 text-sky-400" aria-hidden="true" />
                Choose .pxc File
              </label>
              <input
                id="decrypt-pkg-input"
                type="file"
                accept=".pxc,application/octet-stream"
                onChange={handleFileChange}
                className="sr-only"
              />
              {pkgFile && (
                <span className="font-mono text-xs text-emerald-300">
                  {pkgFile.name} ({(pkgFile.size / 1024).toFixed(1)} KB)
                </span>
              )}
            </div>
          </div>

          <div className="border-t border-slate-800 pt-4">
            <span className="block text-sm font-semibold text-slate-100">
              2. Decryption Key or Passphrase
            </span>
            <div className="mt-2 flex gap-2">
              <button
                type="button"
                onClick={() => setKeyMode("key")}
                className={`flex-1 rounded-lg border py-2 text-xs font-medium ${
                  keyMode === "key"
                    ? "border-sky-500 bg-sky-600 text-white"
                    : "border-slate-700 bg-slate-950 text-slate-300"
                }`}
              >
                256-bit Key (Hex / Base64)
              </button>
              <button
                type="button"
                onClick={() => setKeyMode("password")}
                className={`flex-1 rounded-lg border py-2 text-xs font-medium ${
                  keyMode === "password"
                    ? "border-sky-500 bg-sky-600 text-white"
                    : "border-slate-700 bg-slate-950 text-slate-300"
                }`}
              >
                Passphrase (PBKDF2)
              </button>
            </div>

            <div className="relative mt-3">
              <label htmlFor="decrypt-secret-input" className="sr-only">
                {keyMode === "key" ? "256-bit Key" : "Passphrase"}
              </label>
              <input
                id="decrypt-secret-input"
                type={showSecret ? "text" : "password"}
                value={keyMode === "key" ? keyValue : password}
                onChange={(e) =>
                  keyMode === "key" ? setKeyValue(e.target.value) : setPassword(e.target.value)
                }
                placeholder={
                  keyMode === "key"
                    ? "Enter 64 hex chars or 32-byte Base64 key"
                    : "Enter encryption passphrase"
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pr-10 pl-3 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                aria-label={showSecret ? "Hide key or passphrase" : "Reveal key or passphrase"}
                onClick={() => setShowSecret((v) => !v)}
                className="absolute top-2 right-2.5 text-slate-400 hover:text-slate-200"
              >
                {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-rose-700/70 bg-rose-950/60 p-3 text-sm text-rose-200"
            >
              <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              <div>
                <p className="font-semibold">{error}</p>
                <p className="mt-0.5 text-xs text-rose-300">
                  No plaintext image data was released.
                </p>
              </div>
            </div>
          )}

          <button
            type="button"
            disabled={decrypting}
            onClick={handleDecrypt}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
          >
            <Unlock className="h-4 w-4" aria-hidden="true" />
            {decrypting ? "Verifying & Decrypting..." : "Verify Tag & Decrypt Package"}
          </button>
        </div>

        {/* Output / Decrypted Image Panel */}
        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-sky-300">
            Decryption Output &amp; Integrity Status
          </h3>

          {result ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-950/80 px-3 py-1 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-700/60">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  GCM Tag Verified
                </span>
                <span className="inline-flex items-center gap-1.5 rounded-full bg-sky-950/80 px-3 py-1 text-xs font-semibold text-sky-300 ring-1 ring-sky-700/60">
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  SHA-256 Hash Match: {result.hash_match ? "Exact Match" : "Mismatch"}
                </span>
              </div>

              <div className="flex justify-center rounded-xl border border-slate-800 bg-slate-950 p-3">
                <img
                  src={result.recovered_png_data_url}
                  alt="Recovered lossless decrypted image"
                  className="max-h-56 rounded object-contain"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
                <span>
                  {result.image.width} × {result.image.height} × {result.image.channels}ch •{" "}
                  {result.duration_ms.toFixed(2)} ms
                </span>
                <button
                  type="button"
                  onClick={() => {
                    fetch(result.recovered_png_data_url)
                      .then((r) => r.blob())
                      .then((blob) => triggerDownload(blob, result.recovered_png_filename));
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  Download Lossless PNG
                </button>
              </div>
            </div>
          ) : (
            <div className="flex h-60 items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/50 p-6 text-center text-sm text-slate-400">
              {error
                ? "Decryption rejected — no plaintext image is released on authentication failure."
                : "Upload a .pxc package and run verification to preview and download the lossless PNG."}
            </div>
          )}
        </div>
      </div>

      {stages.length > 0 && <StageTracker title="Decryption Processing Stages" stages={stages} />}
    </div>
  );
}
