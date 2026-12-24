import {
  ApiClientError,
  CSRF_INVALID_ERROR_CODE,
  createSessionAwareRequester,
  type UnauthorizedSessionEvent,
} from "./client";

function assertEqual<T>(actual: T, expected: T, label: string): void {
  if (actual !== expected) {
    throw new Error(
      `Assertion failed (${label}): expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    );
  }
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function runTests(): Promise<void> {
  let passed = 0;

  // A1: CSRF-specific 403 refreshes token once, preserves body/headers, and succeeds
  {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const seenHeaders: Array<{ csrf: string | null; custom: string | null }> = [];
    const seenBodies: unknown[] = [];

    const req = createSessionAwareRequester(async (path, init) => {
      if (path === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(200, { csrf_token: "fresh-csrf-2" });
      }
      mutationCalls += 1;
      const hdrs = new Headers(init?.headers);
      seenHeaders.push({
        csrf: hdrs.get("X-CSRF-Token"),
        custom: hdrs.get("X-Custom-Header"),
      });
      seenBodies.push(init?.body);
      if (mutationCalls === 1) {
        return jsonResponse(403, {
          error: { code: CSRF_INVALID_ERROR_CODE, message: "Missing or invalid CSRF token", details: null },
        });
      }
      return jsonResponse(201, { id: "ok-1" });
    });

    req.setAuthenticated(true);
    req.setCsrf("stale-csrf-1");

    const res = await req.request<{ id: string }>("/api/v1/challenges", {
      method: "POST",
      headers: { "X-Custom-Header": "preserve-me" },
      body: JSON.stringify({ title: "Preserve Body" }),
    });
    assertEqual(res.id, "ok-1", "CSRF 403 single retry succeeded");
    assertEqual(csrfFetches, 1, "CSRF endpoint called once");
    assertEqual(mutationCalls, 2, "mutation called initially + one retry");
    assertEqual(seenHeaders[0]?.csrf, "stale-csrf-1", "initial attempt used stale CSRF");
    assertEqual(seenHeaders[1]?.csrf, "fresh-csrf-2", "retry used refreshed CSRF");
    assertEqual(seenHeaders[1]?.custom, "preserve-me", "custom header preserved on retry");
    assertEqual(seenBodies[0], seenBodies[1], "request body preserved on retry");
  }
  passed += 1;

  // A2: Repeated CSRF-specific 403 on retry stops after 1 retry (no loop)
  {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(200, { csrf_token: `fresh-${csrfFetches}` });
      }
      mutationCalls += 1;
      return jsonResponse(403, {
        error: { code: CSRF_INVALID_ERROR_CODE, message: "Missing or invalid CSRF token", details: null },
      });
    });
    req.setAuthenticated(true);
    req.setCsrf("stale-1");

    let caught: ApiClientError | null = null;
    try {
      await req.request("/api/v1/challenges", { method: "POST", body: JSON.stringify({ title: "LoopTest" }) });
    } catch (err) {
      if (err instanceof ApiClientError) caught = err;
    }
    assertEqual(caught?.status, 403, "failed retry throws 403");
    assertEqual(caught?.code, CSRF_INVALID_ERROR_CODE, "failed retry preserves csrf_invalid code");
    assertEqual(csrfFetches, 1, "CSRF refreshed at most once");
    assertEqual(mutationCalls, 2, "mutation retried at most once");
  }
  passed += 1;

  // B: Admin-role 403 does NOT flush CSRF, fetch token, or replay mutation
  {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(200, { csrf_token: "should-not-fetch" });
      }
      mutationCalls += 1;
      return jsonResponse(403, {
        error: { code: "forbidden", message: "Admin role required", details: null },
      });
    });
    req.setAuthenticated(true);
    req.setCsrf("valid-csrf-token");

    let caught: ApiClientError | null = null;
    try {
      await req.request("/api/v1/users", { method: "POST", body: JSON.stringify({ username: "x" }) });
    } catch (err) {
      if (err instanceof ApiClientError) caught = err;
    }
    assertEqual(caught?.status, 403, "admin 403 preserved");
    assertEqual(caught?.code, "forbidden", "admin 403 code preserved");
    assertEqual(caught?.message, "Admin role required", "admin 403 message preserved");
    assertEqual(csrfFetches, 0, "admin 403 never fetches /auth/csrf");
    assertEqual(mutationCalls, 1, "admin 403 never replays mutation");
    assertEqual(req.hasCsrf(), true, "admin 403 preserves cached CSRF token");
  }
  passed += 1;

  // C & D: Resource-ownership 403 and Origin/Referer 403 never flush CSRF or replay
  for (const [label, path, msg] of [
    ["ownership", "/api/v1/challenges/ch-other", "Access denied"],
    ["origin", "/api/v1/challenges", "Disallowed Origin header"],
    ["referer", "/api/v1/challenges", "Disallowed Referer header"],
  ] as const) {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const req = createSessionAwareRequester(async (p) => {
      if (p === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(200, { csrf_token: "unexpected" });
      }
      mutationCalls += 1;
      return jsonResponse(403, {
        error: { code: "forbidden", message: msg, details: null },
      });
    });
    req.setAuthenticated(true);
    req.setCsrf("valid-csrf");

    let caught: ApiClientError | null = null;
    try {
      await req.request(path, { method: "PATCH", body: JSON.stringify({ title: "x" }) });
    } catch (err) {
      if (err instanceof ApiClientError) caught = err;
    }
    assertEqual(caught?.status, 403, `${label} 403 preserved`);
    assertEqual(csrfFetches, 0, `${label} 403 does not fetch CSRF`);
    assertEqual(mutationCalls, 1, `${label} 403 does not replay`);
    assertEqual(req.hasCsrf(), true, `${label} 403 keeps cached CSRF`);
  }
  passed += 1;

  // E: CSRF refresh failure (non-401 500) does not replay mutation and surfaces original 403 cleanly
  {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(500, { error: { code: "internal_error", message: "boom", details: null } });
      }
      mutationCalls += 1;
      return jsonResponse(403, {
        error: { code: CSRF_INVALID_ERROR_CODE, message: "Missing or invalid CSRF token", details: null },
      });
    });
    req.setAuthenticated(true);
    req.setCsrf("stale-1");

    let caught: ApiClientError | null = null;
    try {
      await req.request("/api/v1/challenges", { method: "POST", body: JSON.stringify({ title: "FailRefresh" }) });
    } catch (err) {
      if (err instanceof ApiClientError) caught = err;
    }
    assertEqual(caught?.status, 403, "failed CSRF refresh surfaces original 403");
    assertEqual(csrfFetches, 1, "CSRF refresh attempted once");
    assertEqual(mutationCalls, 1, "mutation not replayed when refresh yielded no token");
  }
  passed += 1;

  // F & H: 401 session expiry triggers handler once; login & bootstrap 401 stay exempt
  {
    const events: UnauthorizedSessionEvent[] = [];
    const req = createSessionAwareRequester(async () =>
      jsonResponse(401, { error: { code: "unauthorized", message: "Invalid or expired session", details: null } }),
    );
    req.onUnauthorized((ev) => events.push(ev));

    // Bootstrap / login 401 while unauthenticated must not fire expiry banner
    await req.request("/api/v1/auth/me", { method: "GET" }, { suppressUnauthorized: true }).catch(() => undefined);
    await req.request("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ username: "a", password: "b" }) }, { skipCsrf: true }).catch(() => undefined);
    assertEqual(events.length, 0, "bootstrap/login 401 do not trigger expiry handler");

    // Authenticated protected 401 triggers handler exactly once
    req.setAuthenticated(true);
    req.setCsrf("tok-1");
    await req.request("/api/v1/challenges", { method: "POST", body: JSON.stringify({ title: "x" }) }).catch(() => undefined);
    assertEqual(events.length, 1, "authenticated 401 fires expiry handler once");
    assertEqual(req.isAuthenticated(), false, "session marked unauthenticated");
  }
  passed += 1;

  // G: 5xx on unsafe mutation never refreshes CSRF or replays mutation
  {
    let csrfFetches = 0;
    let mutationCalls = 0;
    const req = createSessionAwareRequester(async (path) => {
      if (path === "/api/v1/auth/csrf") {
        csrfFetches += 1;
        return jsonResponse(200, { csrf_token: "unexpected" });
      }
      mutationCalls += 1;
      return jsonResponse(503, { error: { code: "http_503", message: "Service unavailable", details: null } });
    });
    req.setAuthenticated(true);
    req.setCsrf("valid-csrf");

    let caught: ApiClientError | null = null;
    try {
      await req.request("/api/v1/challenges", { method: "POST", body: JSON.stringify({ title: "5xx" }) });
    } catch (err) {
      if (err instanceof ApiClientError) caught = err;
    }
    assertEqual(caught?.status, 503, "503 preserved");
    assertEqual(csrfFetches, 0, "503 never refreshes CSRF");
    assertEqual(mutationCalls, 1, "503 never replays unsafe mutation");
  }
  passed += 1;

  console.log(`clientCsrfRetry unit tests passed: ${passed}/7 (covering R0.1 QA-A-03 scenarios A-H)`);
}

runTests().catch((err) => {
  console.error(err);
  throw err;
});
