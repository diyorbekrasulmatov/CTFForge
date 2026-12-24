import type { SettingItem } from "../../types/api";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import {
  MAX_SETTING_VALUE_CHARS,
  createEmptySettingDraft,
  executeSettingSaveFlow,
  extractSettingApiError,
  validateSettingFormDraft,
  type SettingFormDraft,
} from "./settingsState";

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

async function runSettingsStateTests(): Promise<void> {
  let passed = 0;

  // 1. Draft validation: valid public/empty string, secret non-empty requirement, key syntax, max length
  {
    const okEmptyPublic = validateSettingFormDraft({
      key: "  ui.banner_text  ",
      value: "",
      isSecret: false,
    });
    assert(okEmptyPublic.ok, "empty string allowed for non-secret setting");
    if (okEmptyPublic.ok) {
      assertEqual(okEmptyPublic.payload.key, "ui.banner_text", "trimmed key");
      assertEqual(okEmptyPublic.payload.value, "", "empty string preserved");
      assertEqual(okEmptyPublic.payload.is_secret, false, "is_secret false");
    }

    const badBlankSecret = validateSettingFormDraft({
      key: "api_secret",
      value: "   ",
      isSecret: true,
    });
    assert(!badBlankSecret.ok, "whitespace secret rejected");

    const badKey = validateSettingFormDraft({
      key: "../bad_key",
      value: "v",
      isSecret: false,
    });
    assert(!badKey.ok, "invalid key pattern rejected");

    const badOversized = validateSettingFormDraft({
      key: "too_long",
      value: "x".repeat(MAX_SETTING_VALUE_CHARS + 1),
      isSecret: false,
    });
    assert(!badOversized.ok, "oversized value rejected");
  }
  passed += 1;

  // 2. Duplicate submission blocked while Save Setting is in flight, and success clears draft & refreshes
  {
    const guard = new SingleFlightOperationGuard();
    let draft: SettingFormDraft = {
      key: "platform_name",
      value: "CTFForge HQ",
      isSecret: false,
    };
    let savingStates: boolean[] = [];
    let statusMsg: string | null = null;
    let errMsg: string | null = null;
    let apiCalls = 0;
    let refreshCalls = 0;
    let resolveSave!: (item: SettingItem) => void;

    const p1 = executeSettingSaveFlow({
      draft,
      guard,
      upsertSettingApi: () => {
        apiCalls += 1;
        return new Promise<SettingItem>((r) => {
          resolveSave = r;
        });
      },
      refreshSettings: async () => {
        refreshCalls += 1;
      },
      onSavingChange: (s) => savingStates.push(s),
      onStatusChange: (m) => {
        statusMsg = m;
      },
      onErrorChange: (e) => {
        errMsg = e;
      },
      onDraftReset: () => {
        draft = createEmptySettingDraft();
      },
    });

    const dup = await executeSettingSaveFlow({
      draft,
      guard,
      upsertSettingApi: async () => {
        apiCalls += 1;
        throw new Error("Should not run");
      },
      refreshSettings: async () => undefined,
      onSavingChange: () => undefined,
      onStatusChange: () => undefined,
      onErrorChange: () => undefined,
      onDraftReset: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "concurrent duplicate submit blocked");
    assertEqual(apiCalls, 1, "only one PUT request sent");

    resolveSave({
      key: "platform_name",
      value: "CTFForge HQ",
      is_secret: false,
      updated_at: "2026-12-03T00:00:00Z",
    });
    const out1 = await p1;
    assertEqual(out1.status, "saved", "first submit saved");
    assertEqual(refreshCalls, 1, "settings list refreshed after save");
    assertEqual(draft.key, "", "draft reset after save");
    assertEqual(statusMsg, "Setting saved.", "status message set");
    assertEqual(errMsg, null, "no error on success");
    assertEqual(savingStates.join(","), "true,false", "saving toggled true -> false");
  }
  passed += 1;

  // 3. Recoverable API failure preserves draft, surfaces actionable details message, and never reports success
  {
    const guard = new SingleFlightOperationGuard();
    let draft: SettingFormDraft = {
      key: "webhook_secret",
      value: "keep-this-draft-intact",
      isSecret: true,
    };
    let statusMsg: string | null = "stale";
    let errMsg: string | null = null;

    const failOut = await executeSettingSaveFlow({
      draft,
      guard,
      upsertSettingApi: async () => {
        throw {
          status: 422,
          message: "Request validation failed",
          details: [{ loc: ["body", "key"], msg: "String should match pattern", type: "string_pattern_mismatch" }],
        };
      },
      refreshSettings: async () => {
        throw new Error("Must not refresh on failed PUT");
      },
      onSavingChange: () => undefined,
      onStatusChange: (m) => {
        statusMsg = m;
      },
      onErrorChange: (e) => {
        errMsg = e;
      },
      onDraftReset: () => {
        draft = createEmptySettingDraft();
      },
    });

    assertEqual(failOut.status, "failed", "failed request status");
    assertEqual(statusMsg, null, "no false success message");
    assertEqual(errMsg, "String should match pattern", "actionable validation detail surfaced");
    assertEqual(draft.key, "webhook_secret", "draft key preserved");
    assertEqual(draft.value, "keep-this-draft-intact", "draft value preserved");
    assertEqual(draft.isSecret, true, "draft secret flag preserved");
    assertEqual(guard.isBusy("save-setting"), false, "lock released after failure");
    assertEqual(
      extractSettingApiError({ message: "Admin privileges required" }),
      "Admin privileges required",
      "top-level API error message extracted",
    );
  }
  passed += 1;

  console.log(`settingsState unit tests passed: ${passed}/${passed}`);
}

void runSettingsStateTests();
