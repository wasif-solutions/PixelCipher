"""Downloadable JSON, HTML, and PDF report generation (FR-8)."""

import html
import io
import json
from typing import Tuple

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.models.entities import Operation
from pixelcipher.services.analysis_service import STATISTICAL_DISCLAIMER
from pixelcipher.services.history_service import operation_to_schema

PROTOTYPE_LIMITATIONS = [
    "Educational prototype — not a certified security product.",
    "Entropy, histograms, correlation, and chi-square detect gross structure only; they are not proofs of security.",
    "GCM ciphertext has the same length as the decoded pixel buffer; dimensions are visible in the authenticated header.",
    "Keys, passwords, uploaded images, and ciphertext are never stored or included in reports.",
]


def _build_report_dict(op: Operation) -> dict:
    """Compile non-secret report dictionary from stored Operation and AnalysisResult."""
    schema = operation_to_schema(op)
    return {
        "report_title": "PixelCipher Operation & Security Analysis Report",
        "prototype_notice": "Educational prototype — not a certified security product.",
        "operation": {
            "id": str(schema.id),
            "op_type": schema.op_type,
            "algorithm": schema.algorithm,
            "key_source": schema.key_source,
            "kdf_iterations": schema.kdf_iterations,
            "key_fingerprint": schema.key_fingerprint,
            "nonce_b64": schema.nonce_b64,
            "tag_hex": schema.tag_hex,
            "dimensions": {
                "width": schema.width,
                "height": schema.height,
                "channels": schema.channels,
                "orig_format": schema.orig_format,
                "input_size_bytes": schema.input_size_bytes,
            },
            "hashes": {
                "sha256_plain": schema.sha256_plain,
                "sha256_cipher": schema.sha256_cipher,
            },
            "status": schema.status,
            "duration_ms": schema.duration_ms,
            "created_at": schema.created_at.isoformat(),
            "details": schema.details,
        },
        "analysis_metrics": (
            schema.analysis_result.model_dump() if schema.analysis_result is not None else None
        ),
        "disclaimer": STATISTICAL_DISCLAIMER,
        "limitations": PROTOTYPE_LIMITATIONS,
    }


def _render_html_report(report: dict) -> bytes:
    """Render an escaped, self-contained HTML report."""
    op = report["operation"]
    dims = op["dimensions"]
    hashes = op["hashes"]
    analysis = report["analysis_metrics"]

    def esc(val: object) -> str:
        return html.escape(str(val) if val is not None else "N/A")

    analysis_html = "<p><em>No statistical analysis metrics recorded for this operation.</em></p>"
    if analysis:
        analysis_html = f"""
        <h2>Statistical Analysis Metrics</h2>
        <table>
          <tr><th>Metric</th><th>Original</th><th>AES-256-GCM</th></tr>
          <tr><td>Shannon Entropy (bits)</td><td>{esc(analysis['entropy_orig'])}</td><td>{esc(analysis['entropy_enc'])}</td></tr>
          <tr><td>Horizontal Correlation (r)</td><td>{esc(analysis['corr_h_orig'])}</td><td>{esc(analysis['corr_h_enc'])}</td></tr>
          <tr><td>Vertical Correlation (r)</td><td>{esc(analysis['corr_v_orig'])}</td><td>{esc(analysis['corr_v_enc'])}</td></tr>
          <tr><td>Diagonal Correlation (r)</td><td>{esc(analysis['corr_d_orig'])}</td><td>{esc(analysis['corr_d_enc'])}</td></tr>
          <tr><td>Chi-Square (df=255)</td><td>—</td><td>{esc(analysis['chi_square'])} (p={esc(analysis['p_value'])})</td></tr>
          <tr><td>Sample Pairs</td><td colspan="2">{esc(analysis['sample_pairs'])}</td></tr>
        </table>
        """

    limitations_li = "".join(f"<li>{esc(item)}</li>" for item in report["limitations"])
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>PixelCipher Report - {esc(op['id'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 860px; color: #0f172a; line-height: 1.5; }}
    h1 {{ color: #0f172a; border-bottom: 2px solid #0ea5e9; padding-bottom: 0.5rem; }}
    h2 {{ margin-top: 1.5rem; color: #1e293b; }}
    .notice {{ background: #fef3c7; border-left: 4px solid #d97706; padding: 0.75rem 1rem; margin: 1rem 0; }}
    .disclaimer {{ background: #e0f2fe; border-left: 4px solid #0284c7; padding: 0.75rem 1rem; margin: 1rem 0; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.75rem; text-align: left; font-size: 0.9rem; }}
    th {{ background: #f1f5f9; }}
    code {{ font-family: ui-monospace, monospace; font-size: 0.85rem; word-break: break-all; }}
  </style>
</head>
<body>
  <h1>{esc(report['report_title'])}</h1>
  <div class="notice"><strong>Notice:</strong> {esc(report['prototype_notice'])}</div>
  <h2>Operation Parameters &amp; Cryptographic Metadata</h2>
  <table>
    <tr><th>Operation ID</th><td><code>{esc(op['id'])}</code></td></tr>
    <tr><th>Type</th><td>{esc(op['op_type'])}</td></tr>
    <tr><th>Algorithm</th><td>{esc(op['algorithm'])}</td></tr>
    <tr><th>Status</th><td>{esc(op['status'])}</td></tr>
    <tr><th>Key Source / Fingerprint</th><td>{esc(op['key_source'])} / <code>{esc(op['key_fingerprint'])}</code></td></tr>
    <tr><th>KDF Iterations</th><td>{esc(op['kdf_iterations'])}</td></tr>
    <tr><th>Nonce (Base64)</th><td><code>{esc(op['nonce_b64'])}</code></td></tr>
    <tr><th>GCM Tag (Hex)</th><td><code>{esc(op['tag_hex'])}</code></td></tr>
    <tr><th>Dimensions</th><td>{esc(dims['width'])} x {esc(dims['height'])} x {esc(dims['channels'])} ({esc(dims['orig_format'])})</td></tr>
    <tr><th>SHA-256 Plaintext</th><td><code>{esc(hashes['sha256_plain'])}</code></td></tr>
    <tr><th>SHA-256 Ciphertext</th><td><code>{esc(hashes['sha256_cipher'])}</code></td></tr>
    <tr><th>Duration</th><td>{esc(op['duration_ms'])} ms</td></tr>
    <tr><th>Timestamp (UTC)</th><td>{esc(op['created_at'])}</td></tr>
  </table>
  {analysis_html}
  <div class="disclaimer"><strong>Statistical Metrics Disclaimer:</strong> {esc(report['disclaimer'])}</div>
  <h2>Limitations</h2>
  <ul>{limitations_li}</ul>
</body>
</html>"""
    return body.encode("utf-8")


def _render_pdf_report(report: dict) -> bytes:
    """Render a clean PDF report using ReportLab without any secrets."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 48

    def write_line(text: str, font: str = "Helvetica", size: int = 10, step: int = 15) -> None:
        nonlocal y
        if y < 56:
            c.showPage()
            y = height - 48
        c.setFont(font, size)
        # Wrap long lines cleanly
        max_chars = 92
        while len(text) > max_chars:
            c.drawString(48, y, text[:max_chars])
            y -= step
            text = "  " + text[max_chars:]
            if y < 56:
                c.showPage()
                y = height - 48
                c.setFont(font, size)
        c.drawString(48, y, text)
        y -= step

    op = report["operation"]
    dims = op["dimensions"]
    hashes = op["hashes"]

    write_line("PixelCipher Operation & Security Analysis Report", font="Helvetica-Bold", size=14, step=22)
    write_line(f"Notice: {report['prototype_notice']}", font="Helvetica-Oblique", size=9, step=16)

    write_line("Operation Parameters", font="Helvetica-Bold", size=11, step=18)
    for label, val in [
        ("Operation ID", op["id"]),
        ("Type", op["op_type"]),
        ("Algorithm", op["algorithm"]),
        ("Status", op["status"]),
        ("Key Source", op["key_source"]),
        ("Key Fingerprint", op["key_fingerprint"]),
        ("KDF Iterations", op["kdf_iterations"]),
        ("Nonce (Base64)", op["nonce_b64"]),
        ("GCM Tag (Hex)", op["tag_hex"]),
        ("Dimensions", f"{dims['width']}x{dims['height']}x{dims['channels']} ({dims['orig_format']})"),
        ("SHA-256 Plain", hashes["sha256_plain"]),
        ("SHA-256 Cipher", hashes["sha256_cipher"]),
        ("Duration (ms)", op["duration_ms"]),
        ("Timestamp", op["created_at"]),
    ]:
        write_line(f"{label}: {val if val is not None else 'N/A'}")

    analysis = report["analysis_metrics"]
    if analysis:
        y -= 6
        write_line("Statistical Analysis Metrics", font="Helvetica-Bold", size=11, step=18)
        write_line(f"Entropy (Original / GCM): {analysis['entropy_orig']} / {analysis['entropy_enc']} bits")
        write_line(
            f"Correlation H/V/D (Original): {analysis['corr_h_orig']}, {analysis['corr_v_orig']}, {analysis['corr_d_orig']}"
        )
        write_line(
            f"Correlation H/V/D (GCM): {analysis['corr_h_enc']}, {analysis['corr_v_enc']}, {analysis['corr_d_enc']}"
        )
        write_line(f"Chi-Square (df=255): {analysis['chi_square']} (p-value={analysis['p_value']})")
        write_line(f"Sample Pairs: {analysis['sample_pairs']}")

    y -= 6
    write_line("Statistical Metrics Disclaimer", font="Helvetica-Bold", size=11, step=18)
    write_line(report["disclaimer"], size=9, step=13)

    y -= 6
    write_line("Prototype Limitations", font="Helvetica-Bold", size=11, step=18)
    for item in report["limitations"]:
        write_line(f"- {item}", size=9, step=13)

    c.save()
    return buf.getvalue()


def generate_operation_report(op: Operation, report_format: str) -> Tuple[bytes, str, str]:
    """Generate a downloadable report in JSON, HTML, or PDF format (FR-8.2, FR-8.3)."""
    fmt = (report_format or "json").strip().lower()
    report = _build_report_dict(op)
    op_id_short = str(op.id)[:8]

    try:
        if fmt == "json":
            content = json.dumps(report, indent=2).encode("utf-8")
            return content, "application/json", f"pixelcipher-report-{op_id_short}.json"
        if fmt == "html":
            content = _render_html_report(report)
            return content, "text/html; charset=utf-8", f"pixelcipher-report-{op_id_short}.html"
        if fmt == "pdf":
            content = _render_pdf_report(report)
            return content, "application/pdf", f"pixelcipher-report-{op_id_short}.pdf"
    except PixelCipherError:
        raise
    except Exception as exc:
        raise PixelCipherError(
            message="Report could not be generated. Please try again.",
            status_code=500,
            code="report_generation_failed",
        ) from exc

    raise PixelCipherError(
        message="Unsupported report format. Choose json, html, or pdf.",
        status_code=422,
        code="unsupported_report_format",
    )
