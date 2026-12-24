import type { AuditEvent } from "../../types/api";
import {
  AUDIT_PAGE_SIZE,
  computeAuditPageSummary,
  createDefaultAuditFilters,
  formatAuditActorDisplay,
  hasActiveAuditFilters,
  toAuditListQueryParams,
  validateAuditFilterDraft,
} from "./auditLogState";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

export function runAuditLogStateTests(): number {
  let passed = 0;

  // 1: Default filters, active detection, UUID & date-range validation
  {
    const clean = createDefaultAuditFilters();
    assertEqual(hasActiveAuditFilters(clean), false, "default filters inactive");
    assertEqual(validateAuditFilterDraft(clean), null, "default filters valid");

    const badActor = { ...clean, actorUserId: "not-a-uuid" };
    assert(validateAuditFilterDraft(badActor) !== null, "invalid actor UUID rejected");

    const badDates = {
      ...clean,
      createdAfter: "2026-12-06T12:00",
      createdBefore: "2026-12-06T10:00",
    };
    assert(validateAuditFilterDraft(badDates) !== null, "inverted date range rejected");

    const good = {
      ...clean,
      action: " file.downloaded ",
      targetType: "challenge_file",
      actorUserId: "00000000-0000-4000-8000-000000000001",
    };
    assertEqual(hasActiveAuditFilters(good), true, "populated filter active");
    const params = toAuditListQueryParams(good, 2, AUDIT_PAGE_SIZE);
    assertEqual(params.action, "file.downloaded", "action trimmed");
    assertEqual(params.targetType, "challenge_file", "targetType set");
    assertEqual(params.offset, 100, "offset matches page index 2");
    assertEqual(params.limit, 50, "default page size 50");
  }
  passed += 1;

  // 2: Actor display fallback & pagination summary math
  {
    const baseEvent: AuditEvent = {
      id: "ev-1",
      actor_user_id: "u-uuid-1",
      actor_username: "admin",
      action: "user.created",
      target_type: "user",
      target_id: "u-2",
      metadata_json: null,
      ip_address: "127.0.0.1",
      created_at: "2026-12-06T10:00:00Z",
    };
    assertEqual(formatAuditActorDisplay(baseEvent), "admin", "prefers actor_username");
    assertEqual(
      formatAuditActorDisplay({ ...baseEvent, actor_username: null }),
      "u-uuid-1",
      "falls back to actor_user_id when username omitted",
    );
    assertEqual(
      formatAuditActorDisplay({ ...baseEvent, actor_username: null, actor_user_id: null }),
      "system",
      "null actor renders as system",
    );

    const summary = computeAuditPageSummary(120, 50, 1, 50);
    assertEqual(summary.totalPages, 3, "3 pages for 120 items");
    assertEqual(summary.startIndex, 51, "page 2 starts at 51");
    assertEqual(summary.endIndex, 100, "page 2 ends at 100");
    assertEqual(summary.canPrevious, true, "previous enabled on page 2");
    assertEqual(summary.canNext, true, "next enabled with 20 remaining");

    const empty = computeAuditPageSummary(0, 0, 0, 50);
    assertEqual(empty.startIndex, 0, "empty start index 0");
    assertEqual(empty.endIndex, 0, "empty end index 0");
    assertEqual(empty.canPrevious, false, "no previous on empty");
    assertEqual(empty.canNext, false, "no next on empty");
  }
  passed += 1;

  return passed;
}

const count = runAuditLogStateTests();
if (typeof console !== "undefined") {
  console.log(`auditLogState unit tests passed: ${count}/${count}`);
}
