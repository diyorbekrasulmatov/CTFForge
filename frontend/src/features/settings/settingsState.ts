import type { SettingItem } from "../../types/api";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";

export const MAX_SETTING_KEY_CHARS = 128;
export const MAX_SETTING_VALUE_CHARS = 4_096;
export const SETTING_KEY_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;

export interface SettingFormDraft {
  key: string;
  value: string;
  isSecret: boolean;
}

export interface ValidatedSettingPayload {
  key: string;
  value: string;
  is_secret: boolean;
}

export function createEmptySettingDraft(): SettingFormDraft {
  return {
    key: "",
    value: "",
    isSecret: false,
  };
}

export function validateSettingFormDraft(
  draft: SettingFormDraft,
): { ok: true; payload: ValidatedSettingPayload } | { ok: false; error: string } {
  const cleanKey = draft.key.trim();
  if (!cleanKey) {
    return { ok: false, error: "Setting key is required." };
  }
  if (cleanKey.length > MAX_SETTING_KEY_CHARS) {
    return {
      ok: false,
      error: `Setting key must be ${MAX_SETTING_KEY_CHARS} characters or fewer.`,
    };
  }
  if (cleanKey.includes("..") || !SETTING_KEY_PATTERN.test(cleanKey)) {
    return {
      ok: false,
      error:
        "Setting key must start with a letter, digit, or underscore and use only letters, digits, '_', '.', or '-'.",
    };
  }
  if (draft.isSecret && !draft.value.trim()) {
    return {
      ok: false,
      error: "Secret setting value cannot be empty or whitespace.",
    };
  }
  if (draft.value.length > MAX_SETTING_VALUE_CHARS) {
    return {
      ok: false,
      error: `Setting value must be ${MAX_SETTING_VALUE_CHARS} characters or fewer.`,
    };
  }

  return {
    ok: true,
    payload: {
      key: cleanKey,
      value: draft.value,
      is_secret: draft.isSecret,
    },
  };
}

export function extractSettingApiError(err: unknown, fallback = "Failed to save setting"): string {
  if (!err || typeof err !== "object") {
    return fallback;
  }
  const details = "details" in err ? (err as { details?: unknown }).details : undefined;
  if (Array.isArray(details)) {
    for (const item of details) {
      if (
        item &&
        typeof item === "object" &&
        "msg" in item &&
        typeof (item as { msg?: unknown }).msg === "string" &&
        (item as { msg: string }).msg.trim()
      ) {
        return (item as { msg: string }).msg.trim();
      }
    }
  }
  if (
    "message" in err &&
    typeof (err as { message?: unknown }).message === "string" &&
    (err as { message: string }).message.trim()
  ) {
    return (err as { message: string }).message.trim();
  }
  return fallback;
}

export type SettingSaveOutcome =
  | { status: "duplicate_busy" }
  | { status: "validation_failed"; message: string }
  | { status: "failed"; message: string }
  | { status: "saved"; item: SettingItem; refreshFailed: boolean };

export async function executeSettingSaveFlow(params: {
  draft: SettingFormDraft;
  guard: SingleFlightOperationGuard;
  upsertSettingApi: (payload: ValidatedSettingPayload) => Promise<SettingItem>;
  refreshSettings: () => Promise<void>;
  onSavingChange: (saving: boolean) => void;
  onStatusChange: (message: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onDraftReset: () => void;
}): Promise<SettingSaveOutcome> {
  const {
    draft,
    guard,
    upsertSettingApi,
    refreshSettings,
    onSavingChange,
    onStatusChange,
    onErrorChange,
    onDraftReset,
  } = params;

  const lock = guard.tryAcquire("save-setting");
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  const validated = validateSettingFormDraft(draft);
  if (!validated.ok) {
    lock.release();
    onStatusChange(null);
    onErrorChange(validated.error);
    return { status: "validation_failed", message: validated.error };
  }

  onSavingChange(true);
  onStatusChange(null);
  onErrorChange(null);

  try {
    const saved = await upsertSettingApi(validated.payload);
    onDraftReset();
    onStatusChange("Setting saved.");

    let refreshFailed = false;
    try {
      await refreshSettings();
    } catch (refreshErr) {
      refreshFailed = true;
      onErrorChange(extractSettingApiError(refreshErr, "Setting saved, but list refresh failed"));
    }
    return { status: "saved", item: saved, refreshFailed };
  } catch (err) {
    const msg = extractSettingApiError(err, "Failed to save setting");
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      onSavingChange(false);
    }
  }
}
