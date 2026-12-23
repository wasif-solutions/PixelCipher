export interface ApiSuccessEnvelope<T> {
  status: "success";
  data: T;
}

export interface ApiErrorEnvelope {
  status: "error";
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export interface UserOut {
  id: string;
  username: string;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: UserOut;
}

export interface ProcessingStage {
  name: string;
  status: "pending" | "running" | "done" | "failed";
  duration_ms: number;
  help_text: string;
  detail?: string | null;
}

export interface ImageValidationResponse {
  filename: string;
  orig_format: string;
  content_type: string;
  input_size_bytes: number;
  width: number;
  height: number;
  channels: number;
  preview_data_url: string;
}

export interface ImageDimensions {
  width: number;
  height: number;
  channels: number;
  orig_format: string;
  input_size_bytes: number;
}

export interface GeneratedKeyResponse {
  key_hex: string;
  key_b64: string;
  key_masked: string;
  fingerprint: string;
  key_size_bits: number;
  algorithm: string;
  notice: string;
}

export interface EncryptResponseData {
  operation_id: string;
  algorithm: string;
  key_source: string;
  kdf_iterations?: number | null;
  key_fingerprint: string;
  nonce_b64: string;
  tag_hex: string;
  sha256_plain: string;
  sha256_cipher: string;
  image: ImageDimensions;
  duration_ms: number;
  pxc_filename: string;
  pxc_package_b64: string;
  visual_cipher_data_url: string;
  visual_cipher_label: string;
  ecb_baseline_data_url: string;
  ecb_baseline_label: string;
  generated_key_hex?: string | null;
  generated_key_b64?: string | null;
  generated_key_masked?: string | null;
  stages: ProcessingStage[];
}

export interface DecryptResponseData {
  operation_id: string;
  algorithm: string;
  authenticated: boolean;
  hash_match: boolean;
  key_source: string;
  kdf_iterations?: number | null;
  key_fingerprint: string;
  nonce_b64: string;
  tag_hex: string;
  sha256_plain: string;
  sha256_recovered: string;
  sha256_cipher: string;
  image: ImageDimensions;
  duration_ms: number;
  recovered_png_filename: string;
  recovered_png_data_url: string;
  stages: ProcessingStage[];
}

export interface TamperCaseOutcome {
  label: string;
  accepted: boolean;
  authenticated: boolean;
  hash_match: boolean;
  status_code: number;
  message: string;
  failure_reason?: string | null;
  duration_ms: number;
  plaintext_released: boolean;
  recovered_png_data_url?: string | null;
  stages: ProcessingStage[];
}

export interface TamperTestResponseData {
  operation_id: string;
  target: "ciphertext" | "tag" | "nonce" | "header" | "key";
  flip_bytes: number;
  original_untouched: boolean;
  no_plaintext_statement: string;
  unmodified_reference: TamperCaseOutcome;
  tampered_case: TamperCaseOutcome;
}

export interface ScatterPoint {
  x: number;
  y: number;
}

export interface BufferStatistics {
  label: string;
  histograms: Record<string, number[]>;
  entropy_per_channel: Record<string, number>;
  entropy_overall: number;
  correlation: {
    horizontal: number;
    vertical: number;
    diagonal: number;
  };
  scatter: {
    horizontal: ScatterPoint[];
    vertical: ScatterPoint[];
    diagonal: ScatterPoint[];
  };
  chi_square: {
    statistic: number;
    p_value: number;
    degrees_of_freedom: number;
    critical_value_0_05: number;
    consistent_with_uniform: boolean;
  };
  assessment: "consistent with random data" | "inconsistent with random data";
}

export interface ComparisonRow {
  representation: string;
  entropy_overall: number;
  corr_horizontal: number;
  corr_vertical: number;
  corr_diagonal: number;
  chi_square: number;
  p_value: number;
  assessment: "consistent with random data" | "inconsistent with random data";
}

export interface AnalysisResponseData {
  operation_id: string;
  width: number;
  height: number;
  channels: number;
  sample_pairs: number;
  seed?: number | null;
  disclaimer: string;
  original: BufferStatistics;
  gcm: BufferStatistics;
  ecb: BufferStatistics;
  comparison_table: ComparisonRow[];
}

export interface BenchmarkSizeResult {
  size: number;
  label: string;
  pixels: number;
  payload_bytes: number;
  repetitions: number;
  encrypt_mean_ms: number;
  encrypt_std_ms: number;
  encrypt_throughput_mb_s: number;
  decrypt_mean_ms: number;
  decrypt_std_ms: number;
  decrypt_throughput_mb_s: number;
}

export interface BenchmarkResponseData {
  operation_id: string;
  algorithm: string;
  total_duration_ms: number;
  results: BenchmarkSizeResult[];
}

export interface AnalysisSummaryOut {
  entropy_orig: number;
  entropy_enc: number;
  corr_h_orig: number;
  corr_v_orig: number;
  corr_d_orig: number;
  corr_h_enc: number;
  corr_v_enc: number;
  corr_d_enc: number;
  chi_square: number;
  p_value: number;
  sample_pairs: number;
}

export interface OperationOut {
  id: string;
  op_type: string;
  algorithm: string;
  key_source: string;
  kdf_iterations?: number | null;
  nonce_b64?: string | null;
  width?: number | null;
  height?: number | null;
  channels?: number | null;
  input_size_bytes?: number | null;
  sha256_plain?: string | null;
  sha256_cipher?: string | null;
  status: string;
  duration_ms: number;
  key_fingerprint?: string | null;
  tag_hex?: string | null;
  orig_format?: string | null;
  details?: Record<string, unknown> | null;
  analysis_result?: AnalysisSummaryOut | null;
  created_at: string;
}

export interface PaginatedOperationsOut {
  items: OperationOut[];
  total: number;
  page: number;
  page_size: number;
}

export interface DeleteHistoryOut {
  deleted_count: number;
  message: string;
  operations: OperationOut[];
}

export interface SessionCryptoArtifact {
  pxcBytes: Uint8Array<ArrayBuffer>;
  pxcFilename: string;
  keyOption: "generated" | "supplied" | "password";
  keyOrPassword: string;
  sourceFilename: string;
}
