import type {
  AnalysisRun,
  ApiErrorEnvelope,
  AuditEvent,
  AuditListQueryParams,
  Challenge,
  ChallengeFile,
  ChallengeFileDeleteResponse,
  ChallengeHint,
  CryptoAutoSolveResponse,
  CryptoCatalogResponse,
  CryptoClassicalResponse,
  CryptoFrequencyResponse,
  CryptoHashResponse,
  CryptoLoadedFileResponse,
  CryptoPaddingOracleResponse,
  CryptoRecipeResponse,
  CryptoRecipeStepSpec,
  CryptoRsaResponse,
  CryptoSymmetricResponse,
  CryptoXorResponse,
  DashboardSummary,
  FindingItem,
  ForensicsArchiveResponse,
  ForensicsAudioResponse,
  ForensicsCarveResponse,
  ForensicsCatalogResponse,
  ForensicsHexResponse,
  ForensicsImageResponse,
  ForensicsOverviewResponse,
  ForensicsPcapResponse,
  ForensicsStringsResponse,
  HealthResponse,
  HexPage,
  InvestigationGraphResponse,
  InvestigationImportResponse,
  JobItem,
  JobsListQueryParams,
  KBSearchResponse,
  KBStatsResponse,
  KBWriteupItem,
  LoginResponse,
  MaskedFlag,
  NoteItem,
  RecipeImportResponse,
  ReportExportResponse,
  RevealedFlag,
  ReviewScope,
  SafeScript,
  SavedCommand,
  SavedCryptoRecipe,
  ScriptRunResult,
  SettingItem,
  Technique,
  TimelineEvent,
  ToolStatus,
  User,
  UsersListQueryParams,
  WriteupItem,
} from "../types/api";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export type UnauthorizedSessionEvent = {
  path: string;
  status: 401;
  message: string;
};

export type UnauthorizedSessionHandler = (event: UnauthorizedSessionEvent) => void;

export interface ApiRequestControlOptions {
  skipCsrf?: boolean;
  suppressUnauthorized?: boolean;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

const UNAUTHORIZED_EXEMPT_PATHS: ReadonlySet<string> = new Set([
  "/api/v1/auth/login",
  "/api/v1/auth/local-session",
  "/api/v1/health",
]);

function sanitizeSingleAttachmentName(input: string): string {
  const withoutCtrl = input.replace(/[\r\n\0"';]+/g, "").replace(/\\/g, "/");
  const base = (withoutCtrl.split("/").pop() ?? "").trim();
  return base
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/^\.+/, "")
    .replace(/_{2,}/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 180);
}

export function parseAttachmentFilename(
  contentDisposition: string | null | undefined,
  fallback = "artifact.bin",
): string {
  const cleanFallback = sanitizeSingleAttachmentName(fallback) || "artifact.bin";
  if (!contentDisposition) {
    return cleanFallback;
  }
  const match = /filename="?([^";\r\n]+)"?/i.exec(contentDisposition);
  const raw = match?.[1]?.trim() ?? "";
  if (!raw) {
    return cleanFallback;
  }
  const sanitized = sanitizeSingleAttachmentName(raw);
  if (!sanitized || sanitized === "." || sanitized === "..") {
    return cleanFallback;
  }
  return sanitized;
}

export const SESSION_EXPIRED_DEFAULT_MESSAGE =
  "Your session has expired or is no longer valid. Please sign in again.";

export const CSRF_INVALID_ERROR_CODE = "csrf_invalid";

export function createSessionAwareRequester(fetchImpl: FetchLike) {
  let csrfToken = "";
  let sessionAuthenticated = false;
  let unauthorizedHandler: UnauthorizedSessionHandler | null = null;

  function setCsrf(token: string): void {
    csrfToken = token;
  }

  function clearCsrf(): void {
    csrfToken = "";
  }

  function hasCsrf(): boolean {
    return csrfToken.length > 0;
  }

  function setAuthenticated(authenticated: boolean): void {
    sessionAuthenticated = authenticated;
    if (!authenticated) {
      csrfToken = "";
    }
  }

  function isAuthenticated(): boolean {
    return sessionAuthenticated;
  }

  function onUnauthorized(handler: UnauthorizedSessionHandler | null): () => void {
    unauthorizedHandler = handler;
    return () => {
      if (unauthorizedHandler === handler) {
        unauthorizedHandler = null;
      }
    };
  }

  function notifySessionExpiredOnce(path: string): void {
    clearCsrf();
    if (!sessionAuthenticated) {
      return;
    }
    sessionAuthenticated = false;
    unauthorizedHandler?.({
      path,
      status: 401,
      message: SESSION_EXPIRED_DEFAULT_MESSAGE,
    });
  }

  async function ensureCsrf(signal?: AbortSignal | null): Promise<{ token: string; unauthorized: boolean }> {
    if (csrfToken) {
      return { token: csrfToken, unauthorized: false };
    }
    const resp = await fetchImpl("/api/v1/auth/csrf", {
      credentials: "include",
      signal,
    });
    if (resp.status === 401) {
      clearCsrf();
      return { token: "", unauthorized: true };
    }
    if (resp.ok) {
      const data = (await resp.json()) as { csrf_token: string };
      csrfToken = data.csrf_token;
    }
    return { token: csrfToken, unauthorized: false };
  }

  async function request<T>(
    path: string,
    options: RequestInit = {},
    { skipCsrf = false, suppressUnauthorized = false }: ApiRequestControlOptions = {},
  ): Promise<T> {
    const method = (options.method ?? "GET").toUpperCase();
    const isUnsafe = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
    const pathnameOnly = path.split("?", 1)[0] ?? path;
    const shouldNotifyOn401 =
      !suppressUnauthorized && !UNAUTHORIZED_EXEMPT_PATHS.has(pathnameOnly);

    let csrfFetchGot401 = false;

    const performFetch = async (): Promise<Response> => {
      const headers = new Headers(options.headers);
      if (!(options.body instanceof FormData) && options.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      if (!skipCsrf && isUnsafe) {
        const csrfRes = await ensureCsrf(options.signal);
        if (csrfRes.unauthorized) {
          csrfFetchGot401 = true;
        }
        if (csrfRes.token) {
          headers.set("X-CSRF-Token", csrfRes.token);
        }
      }
      return fetchImpl(path, {
        ...options,
        headers,
        credentials: "include",
      });
    };

    let response = await performFetch();
    let parsedError: ApiErrorEnvelope | null = null;
    let errorBodyConsumed = false;

    const readErrorEnvelope = async (resp: Response): Promise<ApiErrorEnvelope | null> => {
      try {
        return (await resp.json()) as ApiErrorEnvelope;
      } catch {
        return null;
      }
    };

    if (response.status === 401) {
      clearCsrf();
      if (shouldNotifyOn401) {
        notifySessionExpiredOnce(pathnameOnly);
      }
    } else if (response.status === 403 && !skipCsrf && isUnsafe) {
      parsedError = await readErrorEnvelope(response);
      errorBodyConsumed = true;
      if (parsedError?.error?.code === CSRF_INVALID_ERROR_CODE) {
        clearCsrf();
        const refreshed = await ensureCsrf(options.signal);
        if (refreshed.unauthorized) {
          if (shouldNotifyOn401) {
            notifySessionExpiredOnce(pathnameOnly);
          }
          throw new ApiClientError(401, "unauthorized", "Invalid or expired session");
        }
        if (refreshed.token) {
          response = await performFetch();
          parsedError = null;
          errorBodyConsumed = false;
          if (response.status === 401) {
            clearCsrf();
            if (shouldNotifyOn401) {
              notifySessionExpiredOnce(pathnameOnly);
            }
          }
        } else if (csrfFetchGot401 && shouldNotifyOn401) {
          notifySessionExpiredOnce(pathnameOnly);
        }
      }
    }

    if (!response.ok) {
      const parsed = errorBodyConsumed ? parsedError : await readErrorEnvelope(response);
      const err = parsed?.error;
      throw new ApiClientError(
        response.status,
        err?.code ?? `http_${response.status}`,
        err?.message ?? response.statusText,
        err?.details,
      );
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  async function requestBlob(
    path: string,
    fallbackFilename = "artifact.bin",
  ): Promise<{ blob: Blob; filename: string }> {
    const pathnameOnly = path.split("?", 1)[0] ?? path;
    const response = await fetchImpl(path, {
      method: "GET",
      credentials: "include",
    });

    if (response.status === 401) {
      clearCsrf();
      if (!UNAUTHORIZED_EXEMPT_PATHS.has(pathnameOnly)) {
        notifySessionExpiredOnce(pathnameOnly);
      }
    }

    if (!response.ok) {
      let parsed: ApiErrorEnvelope | null = null;
      try {
        parsed = (await response.json()) as ApiErrorEnvelope;
      } catch {
        parsed = null;
      }
      const err = parsed?.error;
      throw new ApiClientError(
        response.status,
        err?.code ?? `http_${response.status}`,
        err?.message ?? response.statusText,
        err?.details,
      );
    }

    const filename = parseAttachmentFilename(
      response.headers.get("Content-Disposition"),
      fallbackFilename,
    );
    const blob = await response.blob();
    return { blob, filename };
  }

  return {
    setCsrf,
    clearCsrf,
    hasCsrf,
    setAuthenticated,
    isAuthenticated,
    onUnauthorized,
    ensureCsrf,
    request,
    requestBlob,
  };
}

const defaultRequester = createSessionAwareRequester((input, init) => fetch(input, init));

export function setCsrfToken(token: string): void {
  defaultRequester.setCsrf(token);
}

export function clearCsrfToken(): void {
  defaultRequester.clearCsrf();
}

export function markSessionAuthenticated(authenticated: boolean): void {
  defaultRequester.setAuthenticated(authenticated);
}

export function registerUnauthorizedHandler(
  handler: UnauthorizedSessionHandler | null,
): () => void {
  return defaultRequester.onUnauthorized(handler);
}

export async function apiRequestBlob(
  path: string,
  fallbackFilename = "artifact.bin",
): Promise<{ blob: Blob; filename: string }> {
  return defaultRequester.requestBlob(path, fallbackFilename);
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  control: ApiRequestControlOptions = {},
): Promise<T> {
  return defaultRequester.request<T>(path, options, control);
}

export interface ChallengeListQueryParams {
  category?: string;
  status?: string;
  difficulty?: string;
  tag?: string;
  q?: string;
  include_archived?: boolean;
  limit?: number;
  offset?: number;
}

export function buildChallengesListPath(params?: ChallengeListQueryParams): string {
  const qs = new URLSearchParams();
  if (params?.category?.trim()) qs.set("category", params.category.trim());
  if (params?.status?.trim()) qs.set("status", params.status.trim());
  if (params?.difficulty?.trim()) qs.set("difficulty", params.difficulty.trim());
  if (params?.tag?.trim()) {
    const cleanTag = params.tag.trim().replace(/^#+/, "").trim().toLowerCase();
    if (cleanTag) qs.set("tag", cleanTag);
  }
  if (params?.q?.trim()) qs.set("q", params.q.trim());
  if (params?.include_archived) qs.set("include_archived", "true");
  if (typeof params?.limit === "number") qs.set("limit", String(params.limit));
  if (typeof params?.offset === "number") qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `/api/v1/challenges${suffix}`;
}

export function buildJobsListPath(params?: JobsListQueryParams): string {
  const qs = new URLSearchParams();
  if (params?.status?.trim()) qs.set("status", params.status.trim().toLowerCase());
  if (params?.toolId?.trim()) qs.set("tool_id", params.toolId.trim());
  if (params?.challengeId?.trim()) qs.set("challenge_id", params.challengeId.trim());
  if (typeof params?.limit === "number" && Number.isFinite(params.limit)) {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(params.limit)));
    qs.set("limit", String(safeLimit));
  }
  if (typeof params?.offset === "number" && Number.isFinite(params.offset)) {
    const safeOffset = Math.max(0, Math.trunc(params.offset));
    qs.set("offset", String(safeOffset));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `/api/v1/jobs${suffix}`;
}

export function buildAuditListPath(params?: AuditListQueryParams): string {
  const qs = new URLSearchParams();
  if (params?.action?.trim()) qs.set("action", params.action.trim());
  if (params?.actorUserId?.trim()) qs.set("actor_user_id", params.actorUserId.trim());
  if (params?.targetType?.trim()) qs.set("target_type", params.targetType.trim());
  if (params?.createdAfter?.trim()) qs.set("created_after", params.createdAfter.trim());
  if (params?.createdBefore?.trim()) qs.set("created_before", params.createdBefore.trim());
  if (typeof params?.limit === "number" && Number.isFinite(params.limit)) {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(params.limit)));
    qs.set("limit", String(safeLimit));
  }
  if (typeof params?.offset === "number" && Number.isFinite(params.offset)) {
    const safeOffset = Math.max(0, Math.trunc(params.offset));
    qs.set("offset", String(safeOffset));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `/api/v1/audit${suffix}`;
}

export function buildUsersListPath(params?: UsersListQueryParams): string {
  const qs = new URLSearchParams();
  if (typeof params?.limit === "number" && Number.isFinite(params.limit)) {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(params.limit)));
    qs.set("limit", String(safeLimit));
  }
  if (typeof params?.offset === "number" && Number.isFinite(params.offset)) {
    const safeOffset = Math.max(0, Math.trunc(params.offset));
    qs.set("offset", String(safeOffset));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `/api/v1/users${suffix}`;
}

export const api = {
  health: () =>
    apiRequest<HealthResponse>("/api/v1/health", {}, { suppressUnauthorized: true }),
  localSession: async (capability: string): Promise<LoginResponse> => {
    const result = await apiRequest<LoginResponse>(
      "/api/v1/auth/local-session",
      { method: "POST", body: JSON.stringify({ capability }) },
      { skipCsrf: true, suppressUnauthorized: true },
    );
    setCsrfToken(result.csrf_token);
    markSessionAuthenticated(true);
    return result;
  },
  login: async (username: string, password: string): Promise<LoginResponse> => {
    const res = await apiRequest<LoginResponse>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password }),
      },
      { skipCsrf: true, suppressUnauthorized: true },
    );
    setCsrfToken(res.csrf_token);
    markSessionAuthenticated(true);
    return res;
  },
  logout: async (): Promise<{ ok: boolean; reconnect_capability?: string }> => {
    try {
      return await apiRequest<{ ok: boolean; reconnect_capability?: string }>(
        "/api/v1/auth/logout",
        { method: "POST" },
        { suppressUnauthorized: true },
      );
    } finally {
      markSessionAuthenticated(false);
      clearCsrfToken();
    }
  },
  me: async (options?: { bootstrap?: boolean }): Promise<User> => {
    const user = await apiRequest<User>(
      "/api/v1/auth/me",
      {},
      { suppressUnauthorized: Boolean(options?.bootstrap) },
    );
    markSessionAuthenticated(true);
    await defaultRequester.ensureCsrf();
    return user;
  },
  listUsers: (params?: UsersListQueryParams) =>
    apiRequest<{ items: User[]; meta: { total: number; limit?: number; offset?: number } }>(
      buildUsersListPath(params),
    ),
  createUser: (payload: {
    username: string;
    email: string | null;
    password: string;
    role: "admin" | "member";
  }) =>
    apiRequest<User>("/api/v1/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listScopes: (actor: string, offset: number, signal?: AbortSignal) =>
    apiRequest<{ items: ReviewScope[]; total: number }>(`/api/v1/scopes?offset=${offset}`, { headers: { "X-Expected-Actor": actor }, signal }),
  createScope: (actor: string, payload: {
    target: string;
    tools: ReviewScope["tools"];
    duration_minutes: number;
    confirmed: true;
  }, signal?: AbortSignal) =>
    apiRequest<ReviewScope>("/api/v1/scopes", { headers: { "X-Expected-Actor": actor }, method: "POST", body: JSON.stringify(payload), signal }),
  revokeScope: (actor: string, id: string, signal?: AbortSignal) =>
    apiRequest<ReviewScope>(`/api/v1/scopes/${encodeURIComponent(id)}/revoke`, { headers: { "X-Expected-Actor": actor }, method: "POST", signal }),
  listSettings: () => apiRequest<{ items: SettingItem[] }>("/api/v1/settings"),
  upsertSetting: (payload: { key: string; value: unknown; is_secret: boolean }) =>
    apiRequest<SettingItem>("/api/v1/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listAudit: (params?: AuditListQueryParams) =>
    apiRequest<{ items: AuditEvent[]; meta: { total: number; limit?: number; offset?: number } }>(
      buildAuditListPath(params),
    ),

  // Challenges
  listChallenges: (params?: ChallengeListQueryParams) =>
    apiRequest<{ items: Challenge[]; meta: { total: number; limit?: number; offset?: number } }>(
      buildChallengesListPath(params),
    ),
  createChallenge: (payload: {
    title: string;
    category: string;
    difficulty: string;
    points?: number | null;
    event_name?: string | null;
    description: string;
    flag_format_regex?: string | null;
    remote_info?: string | null;
    tags: string[];
  }) =>
    apiRequest<Challenge>("/api/v1/challenges", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getChallenge: (id: string) => apiRequest<Challenge>(`/api/v1/challenges/${encodeURIComponent(id)}`),
  updateChallenge: (id: string, payload: Record<string, unknown>) =>
    apiRequest<Challenge>(`/api/v1/challenges/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  archiveChallenge: (id: string) =>
    apiRequest<Challenge>(`/api/v1/challenges/${encodeURIComponent(id)}/archive`, {
      method: "POST",
    }),

  listHints: (id: string) =>
    apiRequest<{ items: ChallengeHint[] }>(`/api/v1/challenges/${encodeURIComponent(id)}/hints`),
  addHint: (
    id: string,
    payload: {
      title: string;
      content: string;
      cost_points?: number | null;
      is_unlocked?: boolean;
    },
  ) =>
    apiRequest<ChallengeHint>(`/api/v1/challenges/${encodeURIComponent(id)}/hints`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateHint: (
    challengeId: string,
    hintId: string,
    payload: {
      title?: string;
      content?: string;
      cost_points?: number | null;
      is_unlocked?: boolean;
    },
  ) =>
    apiRequest<ChallengeHint>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/hints/${encodeURIComponent(hintId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),

  listFiles: (id: string) => apiRequest<{ items: ChallengeFile[] }>(`/api/v1/challenges/${id}/files`),
  uploadFile: (id: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return apiRequest<ChallengeFile>(`/api/v1/challenges/${id}/files`, {
      method: "POST",
      body: form,
    });
  },
  getFileHex: (challengeId: string, fileId: string, offset = 0, limit = 512) => {
    const safeOffset = Math.max(0, Math.min(52_428_800, Math.trunc(offset)));
    const safeLimit = Math.max(64, Math.min(4096, Math.trunc(limit)));
    return apiRequest<HexPage>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/files/${encodeURIComponent(fileId)}/hex?offset=${safeOffset}&limit=${safeLimit}`,
    );
  },
  downloadChallengeFile: (challengeId: string, fileId: string, fallbackFilename = "artifact.bin") =>
    apiRequestBlob(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/files/${encodeURIComponent(fileId)}/download`,
      fallbackFilename,
    ),
  deleteFile: (challengeId: string, fileId: string) =>
    apiRequest<ChallengeFileDeleteResponse>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/files/${encodeURIComponent(fileId)}`,
      {
        method: "DELETE",
      },
    ),

  listFlags: (id: string) => apiRequest<{ items: MaskedFlag[] }>(`/api/v1/challenges/${id}/flags`),
  createFlag: (
    id: string,
    payload: {
      value: string;
      status: string;
      mark_challenge_solved: boolean;
      source_type?: "manual" | "analyzer" | "job" | "lab";
      source_ref_id?: string | null;
    },
  ) =>
    apiRequest<MaskedFlag>(`/api/v1/challenges/${encodeURIComponent(id)}/flags`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateFlagStatus: (
    challengeId: string,
    flagId: string,
    status: "candidate" | "confirmed" | "rejected",
    markChallengeSolved = status === "confirmed",
  ) =>
    apiRequest<MaskedFlag>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/flags/${encodeURIComponent(flagId)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ status, mark_challenge_solved: markChallengeSolved }),
      },
    ),
  revealFlag: (challengeId: string, flagId: string) =>
    apiRequest<RevealedFlag>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/flags/${encodeURIComponent(flagId)}/reveal`,
    ),

  listTimeline: (id: string) =>
    apiRequest<{ items: TimelineEvent[] }>(`/api/v1/challenges/${id}/timeline`),

  // Tools & Jobs
  listTools: () => apiRequest<{ items: ToolStatus[] }>("/api/v1/tools"),
  listJobs: (params?: JobsListQueryParams) =>
    apiRequest<{ items: JobItem[]; meta: { total: number; limit?: number; offset?: number } }>(
      buildJobsListPath(params),
    ),
  listChallengeJobs: (challengeId: string) =>
    apiRequest<{ items: JobItem[]; meta: { total: number } }>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/jobs`,
    ),
  submitJob: (challengeId: string, payload: { tool_id: string; file_id: string; params: Record<string, unknown> }) =>
    apiRequest<JobItem>(`/api/v1/challenges/${encodeURIComponent(challengeId)}/jobs`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getJob: (jobId: string) => apiRequest<JobItem>(`/api/v1/jobs/${encodeURIComponent(jobId)}`),
  downloadJobArtifact: (jobId: string, artifactId: string, fallbackFilename = "job-artifact.txt") =>
    apiRequestBlob(
      `/api/v1/jobs/${encodeURIComponent(jobId)}/artifacts/${encodeURIComponent(artifactId)}/download`,
      fallbackFilename,
    ),
  cancelJob: (jobId: string) =>
    apiRequest<JobItem>(`/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" }),
  rerunJob: (jobId: string) =>
    apiRequest<JobItem>(`/api/v1/jobs/${encodeURIComponent(jobId)}/rerun`, { method: "POST" }),

  // File Analysis
  getFileAnalysis: (challengeId: string, fileId: string) =>
    apiRequest<AnalysisRun>(`/api/v1/challenges/${challengeId}/files/${fileId}/analysis`),
  triggerFileAnalysis: (challengeId: string, fileId: string) =>
    apiRequest<AnalysisRun>(`/api/v1/challenges/${challengeId}/files/${fileId}/analyze`, {
      method: "POST",
    }),

  // Findings, Notes, Writeups, Reports & Dashboard
  listFindings: (challengeId: string) =>
    apiRequest<{ items: FindingItem[] }>(`/api/v1/challenges/${challengeId}/findings`),
  createFinding: (
    challengeId: string,
    payload: {
      title: string;
      category: string;
      severity: string;
      confidence: string;
      content: string;
      file_id?: string | null;
      job_id?: string | null;
      evidence_json?: Record<string, unknown> | unknown[] | null;
    },
    signal?: AbortSignal,
  ) =>
    apiRequest<FindingItem>(`/api/v1/challenges/${encodeURIComponent(challengeId)}/findings`, {
      method: "POST",
      body: JSON.stringify(payload),
      signal,
    }),
  deleteFinding: (challengeId: string, findingId: string) =>
    apiRequest<{ deleted: boolean }>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/findings/${encodeURIComponent(findingId)}`,
      {
        method: "DELETE",
      },
    ),
  updateFinding: (
    challengeId: string,
    findingId: string,
    payload: {
      title?: string;
      category?: string;
      severity?: string;
      confidence?: string;
      content?: string;
      file_id?: string | null;
      job_id?: string | null;
      evidence_json?: Record<string, unknown> | unknown[] | null;
    },
  ) =>
    apiRequest<FindingItem>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/findings/${encodeURIComponent(findingId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),

  listNotes: (challengeId: string) =>
    apiRequest<{ items: NoteItem[] }>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/notes`,
    ),
  createNote: (
    challengeId: string,
    payload: { title: string; content_markdown: string; pinned?: boolean },
  ) =>
    apiRequest<NoteItem>(`/api/v1/challenges/${encodeURIComponent(challengeId)}/notes`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateNote: (
    challengeId: string,
    noteId: string,
    payload: { title?: string; content_markdown?: string; pinned?: boolean },
  ) =>
    apiRequest<NoteItem>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/notes/${encodeURIComponent(noteId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteNote: (challengeId: string, noteId: string) =>
    apiRequest<{ deleted: boolean }>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/notes/${encodeURIComponent(noteId)}`,
      {
        method: "DELETE",
      },
    ),

  getWriteup: (challengeId: string) =>
    apiRequest<{ writeup: WriteupItem | null; default_title?: string }>(
      `/api/v1/challenges/${challengeId}/writeup`,
    ),
  upsertWriteup: (
    challengeId: string,
    payload: { title: string; content_markdown: string; lessons_learned: string; include_flag_explicit: boolean },
  ) =>
    apiRequest<WriteupItem>(`/api/v1/challenges/${challengeId}/writeup`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  exportChallengeReport: (
    challengeId: string,
    payload: { include_flag: boolean; lessons_learned?: string },
  ) =>
    apiRequest<ReportExportResponse>(`/api/v1/challenges/${challengeId}/report/export`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  exportSolvedReports: (includeFlag: boolean) =>
    apiRequest<ReportExportResponse>(`/api/v1/reports/export-solved?include_flag=${includeFlag}`),

  dashboardSummary: () => apiRequest<DashboardSummary>("/api/v1/dashboard/summary"),

  // Phase 6a: Crypto Lab
  cryptoCatalog: () => apiRequest<CryptoCatalogResponse>("/api/v1/crypto/catalog"),
  cryptoRecipe: (payload: {
    text: string;
    steps: Array<string | CryptoRecipeStepSpec>;
    challenge_id?: string | null;
  }) =>
    apiRequest<CryptoRecipeResponse>("/api/v1/crypto/recipe", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSavedRecipes: () =>
    apiRequest<{ items: SavedCryptoRecipe[]; bundle: Record<string, unknown> }>(
      "/api/v1/crypto/recipes",
      { cache: "no-store" },
    ),
  createSavedRecipe: (payload: {
    name: string;
    description?: string;
    steps: CryptoRecipeStepSpec[];
    tags?: string[];
  }) =>
    apiRequest<SavedCryptoRecipe>("/api/v1/crypto/recipes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteSavedRecipe: (recipeId: string) =>
    apiRequest<{ deleted: boolean }>(`/api/v1/crypto/recipes/${encodeURIComponent(recipeId)}`, {
      method: "DELETE",
    }),
  importRecipes: (payload: {
    raw_payload: string;
    format?: "auto" | "cyberchef_url" | "cyberchef_json" | "workbench_json";
    save?: boolean;
  }) =>
    apiRequest<RecipeImportResponse>("/api/v1/crypto/recipes/import", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoFrequency: (text: string) =>
    apiRequest<CryptoFrequencyResponse>("/api/v1/crypto/frequency", {
      method: "POST",
      body: JSON.stringify({ text }),
    }),
  cryptoClassical: (payload: {
    cipher: string;
    mode: string;
    text: string;
    params: Record<string, unknown>;
    challenge_id?: string | null;
  }) =>
    apiRequest<CryptoClassicalResponse>("/api/v1/crypto/classical", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoXor: (payload: Record<string, unknown>) =>
    apiRequest<CryptoXorResponse>("/api/v1/crypto/xor", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoSymmetric: (payload: Record<string, unknown>) =>
    apiRequest<CryptoSymmetricResponse>("/api/v1/crypto/symmetric", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoRsa: (payload: Record<string, unknown>) =>
    apiRequest<CryptoRsaResponse>("/api/v1/crypto/rsa", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoPaddingOracle: (payload: Record<string, unknown>) =>
    apiRequest<CryptoPaddingOracleResponse>("/api/v1/crypto/padding-oracle", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoHash: (payload: { text: string; mode: string }) =>
    apiRequest<CryptoHashResponse>("/api/v1/crypto/hash", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoAutoSolve: (payload: { text: string; challenge_id?: string | null; max_depth?: number }) =>
    apiRequest<CryptoAutoSolveResponse>("/api/v1/crypto/autosolve", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  cryptoLoadChallengeFile: (challengeId: string, fileId: string) =>
    apiRequest<CryptoLoadedFileResponse>(
      `/api/v1/crypto/challenges/${encodeURIComponent(challengeId)}/files/${encodeURIComponent(fileId)}/load`,
    ),

  // Phase 6b: Forensics & Steganography Lab
  forensicsCatalog: () => apiRequest<ForensicsCatalogResponse>("/api/v1/forensics/catalog"),
  forensicsOverview: (challengeId: string, fileId: string, runExiftool = true) =>
    apiRequest<ForensicsOverviewResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/overview?run_exiftool=${runExiftool}`,
    ),
  forensicsHex: (challengeId: string, fileId: string, offset = 0, limit = 512) =>
    apiRequest<ForensicsHexResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/hex?offset=${offset}&limit=${limit}`,
    ),
  forensicsStrings: (
    challengeId: string,
    fileId: string,
    payload: {
      min_len?: number;
      encoding?: "ascii" | "utf16le" | "utf16be" | "both";
      query?: string | null;
      offset_start?: number;
      max_results?: number;
    },
  ) =>
    apiRequest<ForensicsStringsResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/strings`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  forensicsCarve: (
    challengeId: string,
    fileId: string,
    payload: {
      mode: "scan" | "extract_slice";
      offset?: number;
      length?: number;
      label?: string;
      promote_to_challenge_file?: boolean;
    },
  ) =>
    apiRequest<ForensicsCarveResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/carve`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  forensicsArchive: (
    challengeId: string,
    fileId: string,
    payload: {
      mode: "inspect" | "extract";
      selected_entries?: string[] | null;
      selected_entry_indices?: number[] | null;
      max_files?: number;
    },
  ) =>
    apiRequest<ForensicsArchiveResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/archive`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  forensicsImage: (
    challengeId: string,
    fileId: string,
    payload: {
      mode: "png_chunks" | "ihdr_repair" | "bit_plane" | "lsb_extract" | "palette" | "gif_frames";
      channel?: "R" | "G" | "B" | "A" | "gray";
      channels?: "R" | "G" | "B" | "RGB" | "RGBA" | "BGR";
      bit_plane?: number;
      bit_order?: "msb_first" | "lsb_first";
      pixel_order?: "row_major" | "column_major";
      max_output_bytes?: number;
      max_frames?: number;
    },
  ) =>
    apiRequest<ForensicsImageResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/image`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  forensicsAudio: (
    challengeId: string,
    fileId: string,
    payload: {
      mode: "inspect" | "spectrogram" | "lsb_extract";
      channel?: number;
      start_sec?: number;
      duration_sec?: number;
      nperseg?: 256 | 512 | 1024 | 2048;
      colormap?: "viridis" | "magma" | "grayscale";
      bit_plane?: number;
      bit_order?: "msb_first" | "lsb_first";
      max_output_bytes?: number;
    },
  ) =>
    apiRequest<ForensicsAudioResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/audio`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  forensicsPcap: (
    challengeId: string,
    fileId: string,
    payload: {
      mode: "summary" | "stream";
      max_packets?: number;
      stream_index?: number;
      direction?: "both" | "client_to_server" | "server_to_client";
    },
  ) =>
    apiRequest<ForensicsPcapResponse>(
      `/api/v1/forensics/challenges/${challengeId}/files/${fileId}/pcap`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),

  // Phase 9: Knowledge Base, Investigation Graph & Safe Scripts
  kbSearch: (q: string, scope = "all", limit = 25, signal?: AbortSignal) => {
    const params = new URLSearchParams({ q, scope, limit: String(limit) });
    return apiRequest<KBSearchResponse>(`/api/v1/kb/search?${params.toString()}`, {
      cache: "no-store",
      signal,
    });
  },
  kbStats: () => apiRequest<KBStatsResponse>("/api/v1/kb/stats", { cache: "no-store" }),
  listKbWriteups: (category?: string) => {
    const qs = category ? `?category=${encodeURIComponent(category)}` : "";
    return apiRequest<{ items: KBWriteupItem[] }>(`/api/v1/kb/writeups${qs}`, { cache: "no-store" });
  },
  listTechniques: (params?: { category?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.category) sp.set("category", params.category);
    if (params?.q) sp.set("q", params.q);
    const qs = sp.toString();
    return apiRequest<{ items: Technique[] }>(`/api/v1/kb/techniques${qs ? `?${qs}` : ""}`, {
      cache: "no-store",
    });
  },
  createTechnique: (payload: {
    name: string;
    category: string;
    description?: string;
    indicators?: string[];
    references?: string[];
  }) =>
    apiRequest<Technique>("/api/v1/kb/techniques", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteTechnique: (techniqueId: string) =>
    apiRequest<{ deleted: boolean }>(`/api/v1/kb/techniques/${techniqueId}`, {
      method: "DELETE",
    }),
  listChallengeTechniques: (challengeId: string) =>
    apiRequest<{ items: Technique[] }>(`/api/v1/challenges/${challengeId}/techniques`, {
      cache: "no-store",
    }),
  linkChallengeTechnique: (challengeId: string, techniqueId: string) =>
    apiRequest<{ linked: boolean }>(`/api/v1/challenges/${challengeId}/techniques/${techniqueId}`, {
      method: "POST",
    }),
  unlinkChallengeTechnique: (challengeId: string, techniqueId: string) =>
    apiRequest<{ deleted: boolean }>(`/api/v1/challenges/${challengeId}/techniques/${techniqueId}`, {
      method: "DELETE",
    }),
  listSavedCommands: (toolId?: string) => {
    const qs = toolId ? `?tool_id=${encodeURIComponent(toolId)}` : "";
    return apiRequest<{ items: SavedCommand[] }>(`/api/v1/kb/commands${qs}`, { cache: "no-store" });
  },
  createSavedCommand: (payload: {
    tool_id: string;
    name: string;
    description?: string;
    params: Record<string, unknown>;
    tags?: string[];
  }) =>
    apiRequest<SavedCommand>("/api/v1/kb/commands", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteSavedCommand: (commandId: string) =>
    apiRequest<{ deleted: boolean }>(`/api/v1/kb/commands/${commandId}`, {
      method: "DELETE",
    }),
  getInvestigationGraph: (challengeId: string) =>
    apiRequest<InvestigationGraphResponse>(`/api/v1/challenges/${challengeId}/graph`, {
      cache: "no-store",
    }),
  importInvestigationBundle: (
    challengeId: string,
    payload: { bundle_json: string; dry_run?: boolean },
  ) =>
    apiRequest<InvestigationImportResponse>(
      `/api/v1/challenges/${encodeURIComponent(challengeId)}/import-investigation`,
      {
        method: "POST",
        body: JSON.stringify(payload),
        cache: "no-store",
      },
    ),
  listScripts: (challengeId: string) =>
    apiRequest<{ items: SafeScript[] }>(`/api/v1/challenges/${challengeId}/scripts`, {
      cache: "no-store",
    }),
  createScript: (
    challengeId: string,
    payload: { name: string; description?: string; language?: "python"; code: string },
  ) =>
    apiRequest<SafeScript>(`/api/v1/challenges/${challengeId}/scripts`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateScript: (
    challengeId: string,
    scriptId: string,
    payload: { name?: string; description?: string; code?: string },
  ) =>
    apiRequest<SafeScript>(`/api/v1/challenges/${challengeId}/scripts/${scriptId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteScript: (challengeId: string, scriptId: string) =>
    apiRequest<{ deleted: boolean }>(`/api/v1/challenges/${challengeId}/scripts/${scriptId}`, {
      method: "DELETE",
    }),
  approveScript: (challengeId: string, scriptId: string, expectedSha256: string) =>
    apiRequest<SafeScript>(`/api/v1/challenges/${challengeId}/scripts/${scriptId}/approve`, {
      method: "POST",
      body: JSON.stringify({ expected_sha256: expectedSha256 }),
    }),
  runScript: (
    challengeId: string,
    scriptId: string,
    payload: { expected_sha256: string; file_id?: string | null; input_text?: string },
  ) =>
    apiRequest<ScriptRunResult>(`/api/v1/challenges/${challengeId}/scripts/${scriptId}/run`, {
      method: "POST",
      body: JSON.stringify(payload),
      cache: "no-store",
    }),
};
