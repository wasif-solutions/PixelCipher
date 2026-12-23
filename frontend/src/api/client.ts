import type {
  AnalysisResponseData,
  ApiErrorEnvelope,
  ApiSuccessEnvelope,
  BenchmarkResponseData,
  DecryptResponseData,
  DeleteHistoryOut,
  EncryptResponseData,
  GeneratedKeyResponse,
  ImageValidationResponse,
  OperationOut,
  PaginatedOperationsOut,
  ProcessingStage,
  TamperTestResponseData,
  TokenResponse,
  UserOut,
} from "../types/api";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1/pixelcipher";

export class ApiRequestError extends Error {
  status: number;
  code: string;
  stages?: ProcessingStage[];

  constructor(message: string, status: number, code: string, stages?: ProcessingStage[]) {
    super(message);
    this.status = status;
    this.code = code;
    this.stages = stages;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers = new Headers(options.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let message = `Request failed (HTTP ${response.status}).`;
    let code = "request_failed";
    let stages: ProcessingStage[] | undefined;
    try {
      const payload = (await response.json()) as ApiErrorEnvelope;
      if (payload?.error?.message) {
        message = payload.error.message;
        code = payload.error.code || code;
        const details = payload.error.details as { stages?: ProcessingStage[] } | undefined;
        if (details && Array.isArray(details.stages)) {
          stages = details.stages;
        }
      }
    } catch {
      // Fallback to generic status message
    }
    throw new ApiRequestError(message, response.status, code, stages);
  }

  const envelope = (await response.json()) as ApiSuccessEnvelope<T>;
  return envelope.data;
}

export const api = {
  signup(username: string, password: string): Promise<UserOut> {
    return request<UserOut>("/auth/signup", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },

  login(username: string, password: string): Promise<TokenResponse> {
    return request<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },

  me(token: string): Promise<UserOut> {
    return request<UserOut>("/auth/me", { method: "GET" }, token);
  },

  generateKey(token: string): Promise<GeneratedKeyResponse> {
    return request<GeneratedKeyResponse>("/keys/generate", { method: "POST" }, token);
  },

  validateImage(
    token: string,
    form: FormData
  ): Promise<ImageValidationResponse> {
    return request<ImageValidationResponse>(
      "/images/validate",
      { method: "POST", body: form },
      token
    );
  },

  encrypt(token: string, form: FormData): Promise<EncryptResponseData> {
    return request<EncryptResponseData>(
      "/encrypt",
      { method: "POST", body: form },
      token
    );
  },

  decrypt(token: string, form: FormData): Promise<DecryptResponseData> {
    return request<DecryptResponseData>(
      "/decrypt",
      { method: "POST", body: form },
      token
    );
  },

  analyze(token: string, form: FormData): Promise<AnalysisResponseData> {
    return request<AnalysisResponseData>(
      "/analyze",
      { method: "POST", body: form },
      token
    );
  },

  tamperTest(token: string, form: FormData): Promise<TamperTestResponseData> {
    return request<TamperTestResponseData>(
      "/tamper-test",
      { method: "POST", body: form },
      token
    );
  },

  benchmark(
    token: string,
    sizes: number[],
    repetitions: number
  ): Promise<BenchmarkResponseData> {
    return request<BenchmarkResponseData>(
      "/benchmark",
      {
        method: "POST",
        body: JSON.stringify({ sizes, repetitions }),
      },
      token
    );
  },

  listOperations(
    token: string,
    page = 1,
    pageSize = 20
  ): Promise<PaginatedOperationsOut> {
    return request<PaginatedOperationsOut>(
      `/operations?page=${page}&page_size=${pageSize}`,
      { method: "GET" },
      token
    );
  },

  getOperation(token: string, id: string): Promise<OperationOut> {
    return request<OperationOut>(`/operations/${id}`, { method: "GET" }, token);
  },

  deleteOperation(token: string, id: string): Promise<DeleteHistoryOut> {
    return request<DeleteHistoryOut>(`/operations/${id}`, { method: "DELETE" }, token);
  },

  deleteAllOperations(token: string, confirm: boolean): Promise<DeleteHistoryOut> {
    return request<DeleteHistoryOut>(
      `/operations?confirm=${confirm ? "true" : "false"}`,
      { method: "DELETE" },
      token
    );
  },

  async downloadReport(
    token: string,
    id: string,
    format: "json" | "html" | "pdf"
  ): Promise<{ blob: Blob; filename: string }> {
    const res = await fetch(`${API_BASE}/operations/${id}/report?format=${format}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      throw new ApiRequestError("Report could not be generated. Please try again.", res.status, "report_error");
    }
    const blob = await res.blob();
    return { blob, filename: `pixelcipher-report-${id.slice(0, 8)}.${format}` };
  },
};

export function base64ToUint8Array(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
