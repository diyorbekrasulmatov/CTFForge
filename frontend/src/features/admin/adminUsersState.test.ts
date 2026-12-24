import {
  ADMIN_USERS_PAGE_SIZE,
  computeUsersPageSummary,
  isValidOptionalEmail,
  normalizeOptionalEmailInput,
  toUsersListQueryParams,
  validateAdminUserDraft,
} from "./adminUsersState";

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

export function runAdminUsersStateTests(): number {
  let passed = 0;

  // 1: Optional email normalization & validation
  {
    assertEqual(normalizeOptionalEmailInput("   "), null, "whitespace email normalizes to null");
    assertEqual(
      normalizeOptionalEmailInput("  Analyst@CTFForge.Local "),
      "analyst@ctfforge.local",
      "email trimmed and lowercased",
    );
    assertEqual(isValidOptionalEmail(null), true, "null email allowed");
    assertEqual(isValidOptionalEmail("admin@ctfforge.local"), true, ".local domain allowed");
    assertEqual(isValidOptionalEmail("not-an-email"), false, "missing @ rejected");
    assertEqual(isValidOptionalEmail("a..b@example.com"), false, "consecutive dots rejected");
    assertEqual(isValidOptionalEmail("a@b"), false, "single-label domain rejected");

    const badDraft = validateAdminUserDraft({
      username: "teammate1",
      email: "bad-email",
      password: "ValidPassword123!",
      role: "member",
    });
    assertEqual(badDraft.ok, false, "invalid email fails form validation");

    const goodBlank = validateAdminUserDraft({
      username: "  teammate1 ",
      email: "   ",
      password: "ValidPassword123!",
      role: "member",
    });
    assert(goodBlank.ok, "trimmed username + blank email succeeds");
    if (goodBlank.ok) {
      assertEqual(goodBlank.payload.username, "teammate1", "username trimmed");
      assertEqual(goodBlank.payload.email, null, "blank email sent as null");
    }
  }
  passed += 1;

  // 2: Multi-page users pagination math
  {
    const q = toUsersListQueryParams(1, ADMIN_USERS_PAGE_SIZE);
    assertEqual(q.limit, 50, "page limit 50");
    assertEqual(q.offset, 50, "page 1 offset 50");

    const pageSummary = computeUsersPageSummary(75, 25, 1, 50);
    assertEqual(pageSummary.totalPages, 2, "75 users => 2 pages");
    assertEqual(pageSummary.startIndex, 51, "starts at 51");
    assertEqual(pageSummary.endIndex, 75, "ends at 75");
    assertEqual(pageSummary.canPrevious, true, "can go previous");
    assertEqual(pageSummary.canNext, false, "cannot go next on final page");
  }
  passed += 1;

  return passed;
}

const count = runAdminUsersStateTests();
if (typeof console !== "undefined") {
  console.log(`adminUsersState unit tests passed: ${count}/${count}`);
}
