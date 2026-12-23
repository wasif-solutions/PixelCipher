import { useState, type ChangeEvent } from "react";
import {
  ArrowRight,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  Image as ImageIcon,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { api, ApiRequestError, base64ToUint8Array, triggerDownload } from "../api/client";
import type {
  EncryptResponseData,
  GeneratedKeyResponse,
  ImageValidationResponse,
  ProcessingStage,
  SessionCryptoArtifact,
} from "../types/api";
import { StageTracker } from "./StageTracker";

interface EncryptViewProps {
  token: string;
  onArtifactCreated: (artifact: SessionCryptoArtifact, navigateTo?: "decrypt" | "tamper") => void;
  onAnalyzeSample: (sampleOrFile: { file?: File; sampleName?: string }) => void;
}

const SAMPLE_OPTIONS = [
  { id: "gradient", label: "Gradient (512×512)" },
  { id: "checkerboard", label: "Checkerboard (512×512)" },
  { id: "pattern", label: "Geometric Pattern (512×512)" },
];

export function EncryptView({ token, onArtifactCreated, onAnalyzeSample }: EncryptViewProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sampleName, setSampleName] = useState<string>("pattern");
  const [validatedImg, setValidatedImg] = useState<ImageValidationResponse | null>(null);

  const [keyOption, setKeyOption] = useState<"generated" | "supplied" | "password">("generated");
  const [generatedKey, setGeneratedKey] = useState<GeneratedKeyResponse | null>(null);
  const [oneTimeDownloaded, setOneTimeDownloaded] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [suppliedKey, setSuppliedKey] = useState("");
  const [password, setPassword] = useState("");

  const [stages, setStages] = useState<ProcessingStage[]>([]);
  const [result, setResult] = useState<EncryptResponseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [validating, setValidating] = useState(false);
  const [encrypting, setEncrypting] = useState(false);

  async function validateSelection(file: File | null, sample: string | null) {
    setError(null);
    setValidating(true);
    try {
      const form = new FormData();
      if (file) {
        form.append("file", file);
      } else if (sample) {
        form.append("sample_name", sample);
      }
      const res = await api.validateImage(token, form);
      setValidatedImg(res);
    } catch (err) {
      setValidatedImg(null);
      setError(err instanceof ApiRequestError ? err.message : "Image validation failed.");
    } finally {
      setValidating(false);
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    if (!file) return;
    setSelectedFile(file);
    setSampleName("");
    setResult(null);
    void validateSelection(file, null);
  }

  function handleSampleSelect(name: string) {
    setSelectedFile(null);
    setSampleName(name);
    setResult(null);
    void validateSelection(null, name);
  }

  async function handleGenerateKey() {
    setError(null);
    try {
      const gen = await api.generateKey(token);
      setGeneratedKey(gen);
      setOneTimeDownloaded(false);
      setShowKey(false);
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Key generation failed.");
    }
  }

  function handleDownloadKeyOnce(hex: string, b64: string, fingerprint: string) {
    if (oneTimeDownloaded) return;
    const content = JSON.stringify(
      {
        algorithm: "AES-256-GCM",
        key_size_bits: 256,
        fingerprint,
        key_hex: hex,
        key_b64: b64,
        warning: "Keep this key confidential. PixelCipher does not store keys.",
      },
      null,
      2
    );
    triggerDownload(new Blob([content], { type: "application/json" }), `pixelcipher-key-${fingerprint}.json`);
    setOneTimeDownloaded(true);
  }

  async function handleEncrypt() {
    setError(null);
    setResult(null);

    if (!selectedFile && !sampleName) {
      setError("Please select an image or synthetic sample first.");
      return;
    }

    setEncrypting(true);
    setStages([
      { name: "validate", status: "running", duration_ms: 0, help_text: "Validating image..." },
      { name: "decode", status: "pending", duration_ms: 0, help_text: "Decoding pixel buffer..." },
      { name: "key", status: "pending", duration_ms: 0, help_text: "Preparing 256-bit AES key..." },
      { name: "nonce", status: "pending", duration_ms: 0, help_text: "Generating 96-bit CSPRNG nonce..." },
      { name: "encrypt", status: "pending", duration_ms: 0, help_text: "Encrypting with AES-256-GCM..." },
      { name: "package", status: "pending", duration_ms: 0, help_text: "Building .pxc package..." },
    ]);

    try {
      const form = new FormData();
      if (selectedFile) {
        form.append("file", selectedFile);
      } else {
        form.append("sample_name", sampleName);
      }

      let activeKeyOrPw = "";
      let activeOption: "generated" | "supplied" | "password" = keyOption;

      if (keyOption === "generated") {
        if (generatedKey) {
          form.append("key_option", "supplied");
          form.append("key_value", generatedKey.key_hex);
          activeOption = "supplied";
          activeKeyOrPw = generatedKey.key_hex;
        } else {
          form.append("key_option", "generated");
        }
      } else if (keyOption === "supplied") {
        form.append("key_option", "supplied");
        form.append("key_value", suppliedKey);
        activeKeyOrPw = suppliedKey;
      } else {
        form.append("key_option", "password");
        form.append("password", password);
        activeKeyOrPw = password;
      }

      const encRes = await api.encrypt(token, form);
      setResult(encRes);
      setStages(encRes.stages);

      if (encRes.generated_key_hex && encRes.generated_key_b64) {
        setGeneratedKey({
          key_hex: encRes.generated_key_hex,
          key_b64: encRes.generated_key_b64,
          key_masked: encRes.generated_key_masked ?? "****",
          fingerprint: encRes.key_fingerprint,
          key_size_bits: 256,
          algorithm: "AES-256-GCM",
          notice: "Save this key now. PixelCipher never stores keys.",
        });
        setOneTimeDownloaded(false);
        activeKeyOrPw = encRes.generated_key_hex;
        activeOption = "generated";
      }

      const pxcBytes = base64ToUint8Array(encRes.pxc_package_b64);
      onArtifactCreated({
        pxcBytes,
        pxcFilename: encRes.pxc_filename,
        keyOption: activeOption,
        keyOrPassword: activeKeyOrPw,
        sourceFilename: selectedFile?.name ?? `${sampleName}.png`,
      });
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : "Encryption failed. Please try again.");
      setStages((prev) =>
        prev.map((s, idx) => (idx === 0 ? { ...s, status: "failed" } : s))
      );
    } finally {
      setEncrypting(false);
    }
  }

  function sendTo(target: "decrypt" | "tamper") {
    if (!result) return;
    const keyOrPw =
      keyOption === "password"
        ? password
        : keyOption === "supplied"
          ? suppliedKey
          : generatedKey?.key_hex ?? "";
    onArtifactCreated(
      {
        pxcBytes: base64ToUint8Array(result.pxc_package_b64),
        pxcFilename: result.pxc_filename,
        keyOption,
        keyOrPassword: keyOrPw,
        sourceFilename: selectedFile?.name ?? `${sampleName}.png`,
      },
      target
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Encrypt Image (AES-256-GCM)</h2>
          <p className="text-sm text-slate-300">
            Upload a PNG, JPEG, or BMP image (max 10 MB, 25 MP) or pick a synthetic sample.
          </p>
        </div>
        <span className="rounded-full border border-sky-700/60 bg-sky-950/60 px-3 py-1 font-mono text-xs text-sky-300">
          Fixed Key Size: 256-bit • Mode: AES-GCM
        </span>
      </header>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Input Selection & Key Management */}
        <div className="space-y-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <label htmlFor="encrypt-file-input" className="block text-sm font-semibold text-slate-100">
              1. Image Input
            </label>
            <div className="mt-2 flex flex-wrap items-center gap-3">
              <label
                htmlFor="encrypt-file-input"
                className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm font-medium text-slate-100 transition hover:border-sky-500"
              >
                <Upload className="h-4 w-4 text-sky-400" aria-hidden="true" />
                Upload PNG / JPEG / BMP
              </label>
              <input
                id="encrypt-file-input"
                type="file"
                accept=".png,.jpg,.jpeg,.bmp,image/png,image/jpeg,image/bmp"
                onChange={handleFileChange}
                className="sr-only"
              />
              {selectedFile && (
                <span className="text-xs text-emerald-300">Selected: {selectedFile.name}</span>
              )}
            </div>

            <div className="mt-3">
              <span className="block text-xs font-medium text-slate-400">
                Or choose a bundled synthetic sample image:
              </span>
              <div className="mt-1.5 flex flex-wrap gap-2">
                {SAMPLE_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => handleSampleSelect(opt.id)}
                    className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                      !selectedFile && sampleName === opt.id
                        ? "border-sky-500 bg-sky-950/70 text-sky-200"
                        : "border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-500"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => validateSelection(selectedFile, sampleName)}
                  disabled={validating}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  {validating ? "Validating..." : "Preview / Validate"}
                </button>
              </div>
            </div>
          </div>

          {/* Key Management */}
          <div className="border-t border-slate-800 pt-4">
            <span className="block text-sm font-semibold text-slate-100">
              2. Key Management (256-bit Fixed)
            </span>
            <div className="mt-2 grid grid-cols-3 gap-2">
              {(
                [
                  { id: "generated", label: "Generate Key" },
                  { id: "supplied", label: "Enter Key" },
                  { id: "password", label: "Password (PBKDF2)" },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setKeyOption(opt.id)}
                  className={`rounded-lg border px-2.5 py-2 text-xs font-medium transition ${
                    keyOption === opt.id
                      ? "border-sky-500 bg-sky-600 text-white"
                      : "border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-500"
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            {keyOption === "generated" && (
              <div className="mt-3 space-y-2.5 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs text-slate-300">
                    CSPRNG 256-bit key (never stored by server)
                  </span>
                  <button
                    type="button"
                    onClick={handleGenerateKey}
                    className="inline-flex items-center gap-1.5 rounded-md bg-slate-800 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-slate-700"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    {generatedKey ? "Regenerate Key" : "Generate Key Now"}
                  </button>
                </div>

                {generatedKey && (
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 font-mono text-slate-200">
                      <span className="truncate">
                        {showKey ? generatedKey.key_hex : generatedKey.key_masked}
                      </span>
                      <button
                        type="button"
                        aria-label={showKey ? "Hide generated key" : "Reveal generated key"}
                        onClick={() => setShowKey((v) => !v)}
                        className="shrink-0 text-sky-400 hover:text-sky-300"
                      >
                        {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-slate-300">
                      <span>
                        Fingerprint:{" "}
                        <code className="font-mono text-emerald-300">{generatedKey.fingerprint}</code>
                      </span>
                      <button
                        type="button"
                        disabled={oneTimeDownloaded}
                        onClick={() =>
                          handleDownloadKeyOnce(
                            generatedKey.key_hex,
                            generatedKey.key_b64,
                            generatedKey.fingerprint
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-50"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        {oneTimeDownloaded ? "Key Downloaded (One-Time)" : "One-Time Key Download"}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {keyOption === "supplied" && (
              <div className="mt-3 space-y-2">
                <label htmlFor="supplied-key-input" className="block text-xs text-slate-300">
                  256-bit Key (64 hexadecimal characters or Base64 encoding 32 bytes)
                </label>
                <div className="relative">
                  <input
                    id="supplied-key-input"
                    type={showKey ? "text" : "password"}
                    value={suppliedKey}
                    onChange={(e) => setSuppliedKey(e.target.value)}
                    placeholder="e.g., 64 hex chars (a3f1...)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pr-10 pl-3 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    aria-label={showKey ? "Hide key" : "Reveal key"}
                    onClick={() => setShowKey((v) => !v)}
                    className="absolute top-2 right-2.5 text-slate-400 hover:text-slate-200"
                  >
                    {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}

            {keyOption === "password" && (
              <div className="mt-3 space-y-2">
                <label htmlFor="kdf-password-input" className="block text-xs text-slate-300">
                  Passphrase (min 10 chars; PBKDF2-HMAC-SHA256, 600,000 iterations, random 16-byte salt)
                </label>
                <div className="relative">
                  <input
                    id="kdf-password-input"
                    type={showKey ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter at least 10 characters"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pr-10 pl-3 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    aria-label={showKey ? "Hide passphrase" : "Reveal passphrase"}
                    onClick={() => setShowKey((v) => !v)}
                    className="absolute top-2.5 right-2.5 text-slate-400 hover:text-slate-200"
                  >
                    {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            )}
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-700/70 bg-rose-950/60 px-3 py-2 text-sm text-rose-200"
            >
              {error}
            </div>
          )}

          <button
            type="button"
            disabled={encrypting}
            onClick={handleEncrypt}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 px-4 py-3 text-sm font-semibold text-white shadow transition hover:bg-sky-500 disabled:opacity-50"
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            {encrypting ? "Encrypting Image..." : "Encrypt with AES-256-GCM"}
          </button>
        </div>

        {/* Input Preview Panel (FR-11.1) */}
        <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
              <ImageIcon className="h-4 w-4" aria-hidden="true" />
              Input Visualization Panel
            </h3>
            <span className="font-mono text-xs text-slate-400">Algorithm: AES-256-GCM</span>
          </div>

          {validatedImg ? (
            <div className="space-y-3">
              <div className="flex justify-center rounded-xl border border-slate-800 bg-slate-950 p-3">
                <img
                  src={validatedImg.preview_data_url}
                  alt={`Preview of original image ${validatedImg.filename}`}
                  className="max-h-56 rounded object-contain"
                />
              </div>
              <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                <div className="rounded-lg bg-slate-950 p-2.5">
                  <dt className="text-slate-400">File Name</dt>
                  <dd className="truncate font-mono text-slate-100">{validatedImg.filename}</dd>
                </div>
                <div className="rounded-lg bg-slate-950 p-2.5">
                  <dt className="text-slate-400">Format &amp; Size</dt>
                  <dd className="font-mono text-slate-100">
                    {validatedImg.orig_format} ({(validatedImg.input_size_bytes / 1024).toFixed(1)} KB)
                  </dd>
                </div>
                <div className="rounded-lg bg-slate-950 p-2.5">
                  <dt className="text-slate-400">Dimensions</dt>
                  <dd className="font-mono text-slate-100">
                    {validatedImg.width} × {validatedImg.height} × {validatedImg.channels}ch
                  </dd>
                </div>
              </dl>
            </div>
          ) : (
            <div className="flex h-56 flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-6 text-center text-sm text-slate-400">
              <p>Upload an image or click &ldquo;Preview / Validate&rdquo; on a synthetic sample.</p>
              <p className="mt-1 text-xs text-slate-500">
                Selected sample: <code className="text-sky-300">{sampleName || "none"}</code> • Key option:{" "}
                <code className="text-sky-300">{keyOption}</code>
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Processing Visualization Stage Tracker (FR-11) */}
      {stages.length > 0 && <StageTracker title="Encryption Processing Stages" stages={stages} />}

      {/* Output Panel (FR-3, FR-11.5) */}
      {result && (
        <section
          aria-label="Encryption Output"
          className="space-y-5 rounded-2xl border border-emerald-800/60 bg-slate-900/80 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="flex items-center gap-2 text-base font-bold text-emerald-300">
                <FileKey2 className="h-5 w-5" aria-hidden="true" />
                Encryption Complete ({result.duration_ms.toFixed(2)} ms)
              </h3>
              <p className="text-xs text-slate-300">
                Operation ID: <code className="font-mono text-slate-200">{result.operation_id}</code>
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  const bytes = base64ToUint8Array(result.pxc_package_b64);
                  triggerDownload(
                    new Blob([bytes], { type: "application/octet-stream" }),
                    result.pxc_filename
                  );
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                Download {result.pxc_filename}
              </button>
              <button
                type="button"
                onClick={() => sendTo("decrypt")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-600 bg-sky-950/60 px-3 py-2 text-xs font-medium text-sky-200 hover:bg-sky-900/60"
              >
                Send to Decrypt <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => sendTo("tamper")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-600 bg-amber-950/50 px-3 py-2 text-xs font-medium text-amber-200 hover:bg-amber-900/50"
              >
                Send to Tamper Test <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              {!selectedFile && sampleName && (
                <button
                  type="button"
                  onClick={() => onAnalyzeSample({ sampleName })}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700"
                >
                  Open in Analysis <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
              {selectedFile && (
                <button
                  type="button"
                  onClick={() => onAnalyzeSample({ file: selectedFile })}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700"
                >
                  Open in Analysis <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>

          <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">Key Fingerprint ({result.key_source})</dt>
              <dd className="mt-0.5 flex items-center gap-1.5 font-mono text-emerald-300">
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                {result.key_fingerprint}
              </dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">96-bit Nonce (Base64)</dt>
              <dd className="mt-0.5 truncate font-mono text-slate-100">{result.nonce_b64}</dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3">
              <dt className="text-slate-400">128-bit GCM Tag (Hex)</dt>
              <dd className="mt-0.5 truncate font-mono text-slate-100">{result.tag_hex}</dd>
            </div>
            <div className="rounded-lg bg-slate-950 p-3 sm:col-span-2 lg:col-span-3">
              <dt className="text-slate-400">SHA-256 Plaintext Pixels</dt>
              <dd className="mt-0.5 break-all font-mono text-slate-200">{result.sha256_plain}</dd>
              <dt className="mt-2 text-slate-400">SHA-256 GCM Ciphertext</dt>
              <dd className="mt-0.5 break-all font-mono text-slate-200">{result.sha256_cipher}</dd>
            </div>
          </dl>

          {/* Visual Cipher vs Insecure ECB Baseline Comparison (FR-3.5, FR-3.7) */}
          <div className="grid gap-4 md:grid-cols-2">
            <figure className="rounded-xl border border-slate-800 bg-slate-950 p-4">
              <figcaption className="mb-2 flex items-center justify-between text-xs font-semibold text-sky-300">
                <span>AES-256-GCM Visual Cipher</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                  {result.visual_cipher_label}
                </span>
              </figcaption>
              <img
                src={result.visual_cipher_data_url}
                alt="AES-256-GCM visual cipher representation (visualization only, not decryptable)"
                className="mx-auto max-h-56 rounded object-contain"
              />
            </figure>

            <figure className="rounded-xl border border-amber-800/60 bg-slate-950 p-4">
              <figcaption className="mb-2 flex items-center justify-between gap-2 text-xs font-semibold text-amber-300">
                <span className="flex items-center gap-1">
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                  ECB Baseline (Insecure)
                </span>
                <span className="rounded bg-amber-950 px-2 py-0.5 text-amber-200">
                  Visualization only – not downloadable
                </span>
              </figcaption>
              <img
                src={result.ecb_baseline_data_url}
                alt="Insecure AES-ECB baseline visual representation showing pattern leakage"
                className="mx-auto max-h-56 rounded object-contain"
              />
            </figure>
          </div>
        </section>
      )}
    </div>
  );
}
