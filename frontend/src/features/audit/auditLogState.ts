import type { AuditEvent, AuditListQueryParams } from "../../types/api";

export const AUDIT_PAGE_SIZE = 50;

export interface AuditFilterDraft {
  action: string;
  targetType: string;
  actorUserId: string;
  createdAfter: string;
  createdBefore: string;
}

export function createDefaultAuditFilters(): AuditFilterDraft {
  return {
    action: "",
    targetType: "",
    actorUserId: "",
    createdAfter: "",
    createdBefore: "",
  };
}

export function hasActiveAuditFilters(filters: AuditFilterDraft): boolean {
  return Boolean(
    filters.action.trim() ||
      filters.targetType.trim() ||
      filters.actorUserId.trim() ||
      filters.createdAfter.trim() ||
      filters.createdBefore.trim(),
  );
}

function toIsoQueryBoundary(raw: string): string | undefined {
  const clean = raw.trim();
  if (!clean) {
    return undefined;
  }
  const parsed = new Date(clean);
  if (Number.isNaN(parsed.getTime())) {
    return clean;
  }
  return parsed.toISOString();
}

export function validateAuditFilterDraft(filters: AuditFilterDraft): string | null {
  const actor = filters.actorUserId.trim();
  if (
    actor &&
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(actor)
  ) {
    return "Actor User ID must be a valid UUID.";
  }
  const afterRaw = filters.createdAfter.trim();
  const beforeRaw = filters.createdBefore.trim();
  if (afterRaw && beforeRaw) {
    const afterMs = Date.parse(afterRaw);
    const beforeMs = Date.parse(beforeRaw);
    if (!Number.isNaN(afterMs) && !Number.isNaN(beforeMs) && afterMs > beforeMs) {
      return "Start date must be earlier than or equal to end date.";
    }
  }
  return null;
}

export function toAuditListQueryParams(
  filters: AuditFilterDraft,
  pageIndex: number,
  pageSize = AUDIT_PAGE_SIZE,
): AuditListQueryParams {
  const safePage = Math.max(0, Math.trunc(pageIndex));
  const safeSize = Math.max(1, Math.min(200, Math.trunc(pageSize)));
  return {
    limit: safeSize,
    offset: safePage * safeSize,
    action: filters.action.trim() || undefined,
    targetType: filters.targetType.trim() || undefined,
    actorUserId: filters.actorUserId.trim() || undefined,
    createdAfter: toIsoQueryBoundary(filters.createdAfter),
    createdBefore: toIsoQueryBoundary(filters.createdBefore),
  };
}

export function formatAuditActorDisplay(event: AuditEvent): string {
  if (event.actor_username?.trim()) {
    return event.actor_username.trim();
  }
  if (event.actor_user_id?.trim()) {
    return event.actor_user_id.trim();
  }
  return "system";
}

export function computeAuditPageSummary(
  total: number,
  itemCount: number,
  pageIndex: number,
  pageSize = AUDIT_PAGE_SIZE,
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
