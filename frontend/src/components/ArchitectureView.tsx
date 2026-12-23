import { CheckCircle2, Cpu, Database, FileCode2, ShieldAlert, XCircle } from "lucide-react";

export function ArchitectureView() {
  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-bold text-white">System Architecture &amp; Cryptographic Design</h2>
        <p className="text-sm text-slate-300">
          Reference overview of PixelCipher&apos;s Input–Process–Output pipeline,{" "}
          <code className="font-mono text-sky-300">.pxc</code> binary format, statistical formulas,
          and verification test cases.
        </p>
      </header>

      {/* Component Flow */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
          <Cpu className="h-4 w-4" aria-hidden="true" />
          Input → Process → Output Visualization Pipeline
        </h3>
        <div className="grid gap-3 md:grid-cols-4">
          {[
            {
              step: "1. Input",
              body: "User selects PNG/JPEG/BMP (≤10 MB, ≤25 MP) or synthetic sample and chooses a 256-bit key option.",
            },
            {
              step: "2. Process",
              body: "FastAPI validates magic bytes, decodes pixels, prepares key (CSPRNG or PBKDF2 ≥600k), generates 96-bit nonce, and runs AES-256-GCM.",
            },
            {
              step: "3. Output",
              body: "Assembles .pxc package with header AAD, renders visual cipher + insecure ECB baseline, and computes statistical metrics.",
            },
            {
              step: "4. Verification",
              body: "Decryption verifies 128-bit GCM tag & AAD before releasing any pixels; tampered copies are rejected with zero plaintext.",
            },
          ].map((card) => (
            <div key={card.step} className="rounded-xl border border-slate-800 bg-slate-950 p-3.5">
              <p className="font-semibold text-sky-300">{card.step}</p>
              <p className="mt-1 text-xs leading-relaxed text-slate-300">{card.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Appendix D: PXC Package Format */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-sky-300">
          <FileCode2 className="h-4 w-4" aria-hidden="true" />
          Appendix D: .pxc Binary Package Format
        </h3>
        <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { field: "Magic", size: "4 bytes", desc: "ASCII 'PXC1'" },
            { field: "Header Len", size: "4 bytes", desc: "Big-endian uint32 L" },
            { field: "Header", size: "L bytes", desc: "UTF-8 JSON metadata & sha256_plain" },
            { field: "Nonce", size: "12 bytes", desc: "96-bit random CSPRNG nonce" },
            { field: "Ciphertext", size: "W·H·C bytes", desc: "AES-256-GCM output" },
            { field: "Tag", size: "16 bytes", desc: "128-bit GCM auth tag" },
          ].map((seg) => (
            <div key={seg.field} className="rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs">
              <p className="font-mono font-bold text-emerald-300">{seg.field}</p>
              <p className="font-mono text-slate-400">{seg.size}</p>
              <p className="mt-1 text-slate-300">{seg.desc}</p>
            </div>
          ))}
        </div>
        <p className="mt-3 font-mono text-xs text-sky-200">
          Authenticated Associated Data (AAD) = Magic || Header length || Header
        </p>
      </section>

      {/* Success vs Failure Test Cases (UI-4) */}
      <section className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-emerald-800/60 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-emerald-300">
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            Successful Verification Cases
          </h3>
          <ul className="space-y-2 text-xs text-slate-200">
            <li>• <strong>TC-01:</strong> Encrypt-then-decrypt 512×512 PNG reproduces pixels bit-for-bit with hash match.</li>
            <li>• <strong>TC-10 &amp; TC-11:</strong> GCM ciphertext yields entropy ≥ 7.99 bits and |r| ≤ 0.05 across H/V/D.</li>
            <li>• <strong>TC-15:</strong> PBKDF2-HMAC-SHA256 (≥600,000 iterations, random 16-byte salt in header) round-trips cleanly.</li>
            <li>• <strong>TC-24 &amp; TC-25:</strong> Users can delete individual entries or full history while audit logs preserve integrity.</li>
          </ul>
        </div>

        <div className="rounded-2xl border border-rose-800/60 bg-slate-900/70 p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-rose-300">
            <XCircle className="h-4 w-4" aria-hidden="true" />
            Failure &amp; Rejection Cases
          </h3>
          <ul className="space-y-2 text-xs text-slate-200">
            <li>• <strong>TC-02 to TC-05:</strong> Flipping ciphertext, header width (AAD), tag, nonce, or using wrong key rejects with HTTP 400 and zero plaintext.</li>
            <li>• <strong>TC-06 &amp; TC-07:</strong> Executable disguised as .png or &gt;10 MB / &gt;25 MP upload is rejected (413/415/422).</li>
            <li>• <strong>TC-12:</strong> Insecure ECB baseline leaks spatial structure on repeating patterns (visualization only).</li>
            <li>• <strong>TC-22:</strong> 128-bit and 192-bit keys are rejected; AES-256 is mandatory.</li>
          </ul>
        </div>
      </section>

      {/* Appendix E & B Summary */}
      <section className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 text-xs text-slate-300">
          <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-sky-300">
            <Database className="h-4 w-4" aria-hidden="true" />
            Appendix E: Analysis Formulas
          </h3>
          <ul className="space-y-1.5 font-mono">
            <li>• Shannon Entropy: H = -Σ p_i log₂(p_i), H_max = 8 bits</li>
            <li>• Pixel Correlation: r_xy = Σ(x_i - x̄)(y_i - ȳ) / (√Σ(x_i - x̄)² √Σ(y_i - ȳ)²)</li>
            <li>• Chi-Square (df=255): χ² = Σ (O_i - E)² / E, critical ≈ 293.25 at α = 0.05</li>
            <li>• Throughput: T = bytes_processed / t_elapsed (MB/s)</li>
          </ul>
        </div>

        <div className="rounded-2xl border border-amber-800/50 bg-slate-900/70 p-5 text-xs text-slate-300">
          <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-amber-300">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Appendix B: Security Limitations
          </h3>
          <ul className="space-y-1.5">
            <li>• Statistical metrics detect gross structure only and never prove cryptographic security.</li>
            <li>• GCM ciphertext length equals pixel buffer length; dimensions appear in the authenticated header.</li>
            <li>• Educational prototype: no key escrow, HSM storage, MFA, or password reset.</li>
            <li>• Use synthetic or non-sensitive sample images only.</li>
          </ul>
        </div>
      </section>
    </div>
  );
}
