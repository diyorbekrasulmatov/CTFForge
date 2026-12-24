import {
  ApiClientError,
  SESSION_EXPIRED_DEFAULT_MESSAGE,
  createSessionAwareRequester,
  type UnauthorizedSessionEvent,
} from "../../api/client";
import type { LoginResponse, User } from "../../types/api";
import {
  ADMIN_ONLY_NAV_SECTIONS,
  createExplicitLogoutAppSnapshot,
  createSessionExpiredAppSnapshot,
  isRbacForbiddenError,
  syncUserRoleAfterRbacForbidden,
} from "./sessionExpiryState";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const sampleUser: User = {
  id: "user-101",
  username: "operator",
  email: null,
  role: "member",
  is_active: true,
  last_login_at: "2026-11-28T00:00:00Z",
  created_at: "2026-11-28T00:00:00Z",
};

export async function runSessionExpiryTests(): Promise<number> {
  let passed = 0;

  // 18: Initial /auth/me unauthenticated bootstrap does NOT trigger session-expired banner
  {
    const events: UnauthorizedSessionEvent[] = [];
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/me") {
        return jsonResponse(401, {
          error: { code: "unauthorized", message: "Authentication required", details: null },
        });
      }
      return jsonResponse(200, { status: "ok" });
    });
    req.onUnauthorized((ev) => events.push(ev));

    let threw401 = false;
    try {
      await req.request<User>("/api/v1/auth/me", {}, { suppressUnauthorized: true });
    } catch (err) {
      threw401 = err instanceof ApiClientError && err.status === 401;
    }
    assertEqual(threw401, true, "bootstrap /auth/me rejects with 401 when unauthenticated");
    assertEqual(events.length, 0, "unauthenticated bootstrap does not invoke session-expired hook");
    assertEqual(req.isAuthenticated(), false, "remains unauthenticated");
  }
  passed += 1;

  // 17: Invalid login 401 on POST /api/v1/auth/login does NOT trigger global unauthorized handler
  {
    const events: UnauthorizedSessionEvent[] = [];
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/login") {
        return jsonResponse(401, {
          error: { code: "unauthorized", message: "Invalid username or password", details: null },
        });
      }
      return jsonResponse(200, {});
    });
    req.onUnauthorized((ev) => events.push(ev));
    // Even if session flag were armed, /api/v1/auth/login is exempt
    req.setAuthenticated(true);

    let loginErrMessage = "";
    try {
      await req.request<LoginResponse>(
        "/api/v1/auth/login",
        { method: "POST", body: JSON.stringify({ username: "admin", password: "wrong" }) },
        { skipCsrf: true, suppressUnauthorized: true },
      );
    } catch (err) {
      if (err instanceof ApiClientError) {
        loginErrMessage = err.message;
      }
    }
    assertEqual(
      loginErrMessage,
      "Invalid username or password",
      "invalid login surfaces normal credential error",
    );
    assertEqual(events.length, 0, "invalid login 401 never triggers session-expired handler");
  }
  passed += 1;

  // 16, 19 & 20: Protected endpoint 401 invokes global handler ONCE, clears CSRF & protected app state, and repeated concurrent 401s do not loop
  {
    const events: UnauthorizedSessionEvent[] = [];
    let appState = {
      user: sampleUser as User | null,
      activeSection: "challenges",
      selectedChallengeId: "ch-secret-1" as string | null,
      cryptoContext: { challengeId: "ch-secret-1", fileId: "file-1" } as {
        challengeId?: string | null;
        fileId?: string | null;
      },
      forensicsContext: { challengeId: "ch-secret-1", fileId: "file-1" } as {
        challengeId?: string | null;
        fileId?: string | null;
      },
      paletteOpen: true,
      sessionExpiredNotice: null as string | null,
    };

    const req = createSessionAwareRequester(async () =>
      jsonResponse(401, {
        error: { code: "unauthorized", message: "Invalid or expired session", details: null },
      }),
    );
    req.setCsrf("csrf-token-active-1");
    req.setAuthenticated(true);
    req.onUnauthorized((ev) => {
      events.push(ev);
      appState = createSessionExpiredAppSnapshot("dashboard", ev.message);
    });

    // Fire 5 protected requests concurrently (simulating ChallengeWorkspaceView refreshAll on expired session)
    const results = await Promise.allSettled([
      req.request("/api/v1/challenges/ch-secret-1"),
      req.request("/api/v1/challenges/ch-secret-1/files"),
      req.request("/api/v1/challenges/ch-secret-1/jobs"),
      req.request("/api/v1/challenges/ch-secret-1/findings"),
      req.request("/api/v1/dashboard/summary"),
    ]);

    assertEqual(results.length, 5, "all 5 concurrent promises settled");
    assertEqual(events.length, 1, "global unauthorized handler invoked ONCE across concurrent 401s");
    assertEqual(req.hasCsrf(), false, "in-memory CSRF token cleared on 401");
    assertEqual(req.isAuthenticated(), false, "authenticated flag cleared");
    assertEqual(appState.user, null, "user cleared -> returns to LoginView");
    assertEqual(appState.selectedChallengeId, null, "protected challenge selection cleared");
    assertEqual(appState.cryptoContext.challengeId, undefined, "crypto lab context cleared");
    assertEqual(appState.forensicsContext.challengeId, undefined, "forensics lab context cleared");
    assertEqual(appState.paletteOpen, false, "command palette closed");
    assertEqual(
      appState.sessionExpiredNotice,
      SESSION_EXPIRED_DEFAULT_MESSAGE,
      "session-expired banner message populated once",
    );

    // Subsequent 401 before re-login still does not cause repeated redirect callbacks
    await req.request("/api/v1/jobs").catch(() => undefined);
    assertEqual(events.length, 1, "repeated 401 while logged out does not re-fire callback");
  }
  passed += 1;

  // 21: CSRF 403 refresh/retry and RBAC 403 behavior remain intact without false session-expiry
  {
    const events: UnauthorizedSessionEvent[] = [];
    const seenCsrfHeaders: string[] = [];
    let postAttempt = 0;

    const req = createSessionAwareRequester(async (path, init) => {
      if (path === "/api/v1/auth/csrf") {
        return jsonResponse(200, { csrf_token: "fresh-csrf-token-2" });
      }
      if (path === "/api/v1/challenges") {
        postAttempt += 1;
        const hdrs = new Headers(init?.headers);
        seenCsrfHeaders.push(hdrs.get("X-CSRF-Token") ?? "");
        if (postAttempt === 1) {
          return jsonResponse(403, {
            error: { code: "csrf_invalid", message: "Missing or invalid CSRF token", details: null },
          });
        }
        return jsonResponse(201, { id: "ch-new" });
      }
      if (path === "/api/v1/users") {
        // Genuine RBAC 403 even after CSRF refresh
        return jsonResponse(403, {
          error: { code: "forbidden", message: "Admin access required", details: null },
        });
      }
      return jsonResponse(200, {});
    });

    req.setCsrf("stale-csrf-token-1");
    req.setAuthenticated(true);
    req.onUnauthorized((ev) => events.push(ev));

    const created = await req.request<{ id: string }>("/api/v1/challenges", {
      method: "POST",
      body: JSON.stringify({ title: "CSRF Retry Check" }),
    });
    assertEqual(created.id, "ch-new", "CSRF 403 transparently refreshed token and retried POST");
    assertEqual(seenCsrfHeaders[0], "stale-csrf-token-1", "first attempt sent stale CSRF");
    assertEqual(seenCsrfHeaders[1], "fresh-csrf-token-2", "retry sent refreshed CSRF");
    assertEqual(events.length, 0, "CSRF 403 did not trigger session expiration");
    assertEqual(req.isAuthenticated(), true, "session remains authenticated");

    // RBAC 403 throws 403 without triggering session expiration
    let rbacStatus = 0;
    try {
      await req.request("/api/v1/users", {
        method: "POST",
        body: JSON.stringify({ username: "x" }),
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        rbacStatus = err.status;
      }
    }
    assertEqual(rbacStatus, 403, "RBAC 403 surfaces as 403 ApiClientError");
    assertEqual(events.length, 0, "RBAC 403 does not trigger session expiration");
  }
  passed += 1;

  // 22: Successful re-login restores normal operation and re-arms session expiry for future sessions
  {
    const events: UnauthorizedSessionEvent[] = [];
    let sessionValid = false;

    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/login") {
        sessionValid = true;
        return jsonResponse(200, {
          user: sampleUser,
          csrf_token: "relogin-csrf-token-99",
        });
      }
      if (path === "/api/v1/dashboard/summary") {
        if (!sessionValid) {
          return jsonResponse(401, {
            error: { code: "unauthorized", message: "Invalid or expired session", details: null },
          });
        }
        return jsonResponse(200, { counts: { total_challenges: 3 } });
      }
      return jsonResponse(200, {});
    });

    // Session 1 expires
    req.setAuthenticated(true);
    req.onUnauthorized((ev) => events.push(ev));
    await req.request("/api/v1/dashboard/summary").catch(() => undefined);
    assertEqual(events.length, 1, "first session expiry recorded");

    // Operator re-authenticates
    const loginRes = await req.request<LoginResponse>(
      "/api/v1/auth/login",
      { method: "POST", body: JSON.stringify({ username: "operator", password: "valid" }) },
      { skipCsrf: true, suppressUnauthorized: true },
    );
    req.setCsrf(loginRes.csrf_token);
    req.setAuthenticated(true);

    const dash = await req.request<{ counts: { total_challenges: number } }>(
      "/api/v1/dashboard/summary",
    );
    assertEqual(dash.counts.total_challenges, 3, "protected requests succeed after re-login");
    assertEqual(req.hasCsrf(), true, "new CSRF token stored in memory");
    assertEqual(events.length, 1, "no spurious expiry after re-login");

    // Explicit logout clears notice cleanly
    const logoutSnap = createExplicitLogoutAppSnapshot("dashboard");
    assertEqual(logoutSnap.sessionExpiredNotice, null, "explicit logout has no expiry warning");

    // If second session later expires, handler fires once again
    sessionValid = false;
    await req.request("/api/v1/dashboard/summary").catch(() => undefined);
    assertEqual(events.length, 2, "re-armed session expiry fires cleanly if second session expires");
  }
  passed += 1;

  // QA-L-05: Distinguish RBAC 403 from csrf_invalid 403 and re-sync user role on demotion
  {
    const rbacErr = new ApiClientError(403, "forbidden", "Admin access required");
    const csrfErr = new ApiClientError(403, "csrf_invalid", "Missing or invalid CSRF token");
    const notFoundErr = new ApiClientError(404, "not_found", "Not found");

    assertEqual(isRbacForbiddenError(rbacErr), true, "RBAC 403 detected cleanly");
    assertEqual(isRbacForbiddenError(csrfErr), false, "csrf_invalid 403 ignored");
    assertEqual(isRbacForbiddenError(notFoundErr), false, "non-403 ignored");

    let currentUser: User = { ...sampleUser, role: "admin" };
    let currentSection = "audit";
    const capturedNotices: string[] = [];

    const outcome = await syncUserRoleAfterRbacForbidden({
      activeSection: currentSection,
      fallbackSection: "dashboard",
      adminOnlySections: ADMIN_ONLY_NAV_SECTIONS,
      fetchMe: async () => ({ ...sampleUser, role: "member" }),
      onUserUpdated: (u) => {
        currentUser = u;
      },
      onRedirectSection: (sec, notice) => {
        currentSection = sec;
        capturedNotices.push(notice);
      },
    });
    assertEqual(outcome.refreshed, true, "role re-sync succeeded");
    assertEqual(outcome.demoted, true, "detected role demotion");
    assertEqual(currentUser.role, "member", "cached user role updated to member");
    assertEqual(currentSection, "dashboard", "redirected out of admin-only audit view");
    assertEqual(
      capturedNotices.length === 1 && capturedNotices[0]!.length > 0,
      true,
      "surfaced demotion notice",
    );

    // Non-admin section (e.g. settings) updates role without overriding active section
    let settingsSection = "settings";
    let settingsNotice: string | null = null;
    await syncUserRoleAfterRbacForbidden({
      activeSection: settingsSection,
      fallbackSection: "dashboard",
      adminOnlySections: ADMIN_ONLY_NAV_SECTIONS,
      fetchMe: async () => ({ ...sampleUser, role: "member" }),
      onUserUpdated: (u) => {
        currentUser = u;
      },
      onRedirectSection: (sec, notice) => {
        settingsSection = sec;
        settingsNotice = notice;
      },
    });
    assertEqual(settingsSection, "settings", "stays on shared settings view after demotion");
    assertEqual(settingsNotice, null, "no forced redirect notice from settings view");
  }
  passed += 1;

  return passed;
}

async function main(): Promise<void> {
  const count = await runSessionExpiryTests();
  if (typeof console !== "undefined") {
    console.log(
      `sessionExpiryState unit tests passed: ${count}/${count} (covering P0-4C + QA-L-05)`,
    );
  }
}

void main();
