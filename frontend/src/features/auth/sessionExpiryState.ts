import type { User } from "../../types/api";
import {
  CSRF_INVALID_ERROR_CODE,
  SESSION_EXPIRED_DEFAULT_MESSAGE,
} from "../../api/client";

export const ADMIN_ONLY_NAV_SECTIONS: ReadonlySet<string> = new Set(["users", "audit", "scopes"]);
export const ROLE_DEMOTED_NOTICE =
  "Administrator privileges are no longer active for your account. Navigation has been updated.";

export function isRbacForbiddenError(err: unknown): boolean {
  if (!err || typeof err !== "object" || !("status" in err)) {
    return false;
  }
  const statusVal = (err as { status?: unknown }).status;
  const codeVal = "code" in err ? (err as { code?: unknown }).code : undefined;
  return statusVal === 403 && codeVal !== CSRF_INVALID_ERROR_CODE;
}

export async function syncUserRoleAfterRbacForbidden<TSection extends string>(params: {
  activeSection: TSection;
  fallbackSection: TSection;
  adminOnlySections?: ReadonlySet<string>;
  fetchMe: () => Promise<User>;
  onUserUpdated: (user: User) => void;
  onRedirectSection: (section: TSection, notice: string) => void;
}): Promise<{ refreshed: boolean; demoted: boolean; user: User | null }> {
  const {
    activeSection,
    fallbackSection,
    adminOnlySections = ADMIN_ONLY_NAV_SECTIONS,
    fetchMe,
    onUserUpdated,
    onRedirectSection,
  } = params;
  try {
    const freshUser = await fetchMe();
    onUserUpdated(freshUser);
    const demoted = freshUser.role !== "admin";
    if (demoted && adminOnlySections.has(activeSection)) {
      onRedirectSection(fallbackSection, ROLE_DEMOTED_NOTICE);
    }
    return { refreshed: true, demoted, user: freshUser };
  } catch {
    return { refreshed: false, demoted: false, user: null };
  }
}

export interface ProtectedNavigationResetSnapshot<TSection extends string = "dashboard"> {
  user: User | null;
  activeSection: TSection;
  selectedChallengeId: string | null;
  cryptoContext: { challengeId?: string | null; fileId?: string | null };
  forensicsContext: { challengeId?: string | null; fileId?: string | null };
  paletteOpen: boolean;
  sessionExpiredNotice: string | null;
}

export function createSessionExpiredAppSnapshot<TSection extends string = "dashboard">(
  defaultSection: TSection,
  message: string = SESSION_EXPIRED_DEFAULT_MESSAGE,
): ProtectedNavigationResetSnapshot<TSection> {
  return {
    user: null,
    activeSection: defaultSection,
    selectedChallengeId: null,
    cryptoContext: {},
    forensicsContext: {},
    paletteOpen: false,
    sessionExpiredNotice: message || SESSION_EXPIRED_DEFAULT_MESSAGE,
  };
}

export function createExplicitLogoutAppSnapshot<TSection extends string = "dashboard">(
  defaultSection: TSection,
): ProtectedNavigationResetSnapshot<TSection> {
  return {
    user: null,
    activeSection: defaultSection,
    selectedChallengeId: null,
    cryptoContext: {},
    forensicsContext: {},
    paletteOpen: false,
    sessionExpiredNotice: null,
  };
}
