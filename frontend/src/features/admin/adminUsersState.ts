import type { UsersListQueryParams } from "../../types/api";

export const ADMIN_USERS_PAGE_SIZE = 50;

const EMAIL_FORMAT_RE =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeOptionalEmailInput(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase();
  return cleaned.length > 0 ? cleaned : null;
}

export function isValidOptionalEmail(normalizedEmail: string | null): boolean {
  if (normalizedEmail === null) {
    return true;
  }
  if (normalizedEmail.length > 255) {
    return false;
  }
  const atIdx = normalizedEmail.indexOf("@");
  if (atIdx <= 0 || atIdx !== normalizedEmail.lastIndexOf("@")) {
    return false;
  }
  const local = normalizedEmail.slice(0, atIdx);
  const domain = normalizedEmail.slice(atIdx + 1);
  if (
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    domain.length < 3 ||
    domain.length > 253
  ) {
    return false;
  }
  return EMAIL_FORMAT_RE.test(normalizedEmail);
}

export interface AdminUserCreateDraft {
  username: string;
  email: string;
  password: string;
  role: "member" | "admin";
}

export function validateAdminUserDraft(draft: AdminUserCreateDraft):
  | {
      ok: true;
      payload: {
        username: string;
        email: string | null;
        password: string;
        role: "member" | "admin";
      };
    }
  | { ok: false; error: string } {
  const cleanUsername = draft.username.trim();
  if (cleanUsername.length < 3 || cleanUsername.length > 64) {
    return { ok: false, error: "Username must be between 3 and 64 characters." };
  }
  if (!/^[A-Za-z0-9_.\-]+$/.test(cleanUsername)) {
    return {
      ok: false,
      error: "Username may only contain letters, numbers, dots, underscores, and hyphens.",
    };
  }
  const normalizedEmail = normalizeOptionalEmailInput(draft.email);
  if (!isValidOptionalEmail(normalizedEmail)) {
    return { ok: false, error: "Enter a valid email address or leave blank." };
  }
  if (draft.password.length < 8 || draft.password.length > 256) {
    return { ok: false, error: "Password must be between 8 and 256 characters." };
  }
  return {
    ok: true,
    payload: {
      username: cleanUsername,
      email: normalizedEmail,
      password: draft.password,
      role: draft.role,
    },
  };
}

export function toUsersListQueryParams(
  pageIndex: number,
  pageSize = ADMIN_USERS_PAGE_SIZE,
): UsersListQueryParams {
  const safePage = Math.max(0, Math.trunc(pageIndex));
  const safeSize = Math.max(1, Math.min(200, Math.trunc(pageSize)));
  return {
    limit: safeSize,
    offset: safePage * safeSize,
  };
}

export function computeUsersPageSummary(
  total: number,
  itemCount: number,
  pageIndex: number,
  pageSize = ADMIN_USERS_PAGE_SIZE,
): {
  total: number;
  pageIndex: number;
  totalPages: number;
  startIndex: number;
  endIndex: number;
  canPrevious: boolean;
  canNext: boolean;
} {
  const safeTotal = Math.max(0, total);
  const totalPages = Math.max(1, Math.ceil(safeTotal / pageSize));
  const clampedPage = Math.max(0, Math.min(pageIndex, totalPages - 1));
  const offset = clampedPage * pageSize;
  const startIndex = safeTotal === 0 || itemCount === 0 ? 0 : offset + 1;
  const endIndex = safeTotal === 0 || itemCount === 0 ? 0 : offset + itemCount;
  return {
    total: safeTotal,
    pageIndex: clampedPage,
    totalPages,
    startIndex,
    endIndex,
    canPrevious: clampedPage > 0,
    canNext: offset + itemCount < safeTotal,
  };
}
