import type { HealthResponse, User } from "../../types/api";
import { bootstrapAppSession, isPasswordlessLocalMode } from "./localSessionState";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

const sampleAdmin: User = {
  id: "admin-1",
  username: "admin",
  email: null,
  role: "admin",
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-17T00:00:00Z",
};

const authHealth: HealthResponse = {
  auth_enabled: true,
  local_operator: false,
  status: "ok",
  service: "ctfforge",
  run_mode: "dev-local",
  job_backend: "inline",
};

const localHealth: HealthResponse = {
  auth_enabled: false,
  local_operator: true,
  status: "ok",
  service: "ctfforge",
  run_mode: "dev-local",
  job_backend: "inline",
};

async function runTests(): Promise<void> {
  assertEqual(isPasswordlessLocalMode(undefined), false, "undefined health");
  assertEqual(isPasswordlessLocalMode(authHealth), false, "authEnabled=true health");
  assertEqual(isPasswordlessLocalMode(localHealth), true, "authEnabled=false health");
  assertEqual(
    isPasswordlessLocalMode({ ...authHealth, auth_enabled: undefined, local_operator: true }),
    true,
    "legacy local_operator flag fallback",
  );

  // 1. Authenticated mode with valid session
  const res1 = await bootstrapAppSession({
    fetchHealth: async () => authHealth,
    fetchMe: async () => sampleAdmin,
  });
  assertEqual(res1.user?.id, "admin-1", "auth valid user");
  assertEqual(res1.localDisconnected, false, "auth valid not disconnected");

  // 2. Authenticated mode with 401 -> renders login
  const res2 = await bootstrapAppSession({
    fetchHealth: async () => authHealth,
    fetchMe: async () => {
      throw new Error("401");
    },
  });
  assertEqual(res2.user, null, "auth 401 user null");
  assertEqual(res2.localDisconnected, false, "auth 401 not localDisconnected");

  // 3. Passwordless mode with valid existing handoff cookie -> reuses session directly
  const res3 = await bootstrapAppSession({
    fetchHealth: async () => localHealth,
    fetchMe: async () => sampleAdmin,
  });
  assertEqual(res3.user?.id, "admin-1", "passwordless existing cookie");
  assertEqual(res3.localDisconnected, false, "passwordless connected");

  // 4. Passwordless mode with no cookie (401 on me) -> disconnected card without empty bootstrap
  const res4 = await bootstrapAppSession({
    fetchHealth: async () => localHealth,
    fetchMe: async () => {
      throw new Error("401");
    },
  });
  assertEqual(res4.user, null, "passwordless no cookie user null");
  assertEqual(res4.localDisconnected, true, "passwordless no cookie sets localDisconnected");
  assertEqual(res4.errorMessage, null, "passwordless no cookie has no error");
}

void runTests();
