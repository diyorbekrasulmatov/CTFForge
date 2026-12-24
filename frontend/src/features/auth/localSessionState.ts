import type { HealthResponse, User } from "../../types/api";

export interface LocalSessionBootstrapResult {
  health?: HealthResponse;
  user: User | null;
  localDisconnected: boolean;
  errorMessage: string | null;
}

export function isPasswordlessLocalMode(health: HealthResponse | undefined): boolean {
  return health?.auth_enabled === false || health?.local_operator === true;
}

export async function bootstrapAppSession(deps: {
  fetchHealth: () => Promise<HealthResponse>;
  fetchMe: () => Promise<User>;
}): Promise<LocalSessionBootstrapResult> {
  let health: HealthResponse | undefined;
  try {
    health = await deps.fetchHealth();
  } catch (err) {
    return {
      health: undefined,
      user: null,
      localDisconnected: false,
      errorMessage: err instanceof Error ? err.message : "Unable to reach CTFForge API.",
    };
  }

  try {
    const user = await deps.fetchMe();
    return {
      health,
      user,
      localDisconnected: false,
      errorMessage: null,
    };
  } catch {
    if (!isPasswordlessLocalMode(health)) {
      return {
        health,
        user: null,
        localDisconnected: false,
        errorMessage: null,
      };
    }
    // Never attempt unauthenticated local bootstrap without a launcher or logout capability.
    return {
      health,
      user: null,
      localDisconnected: true,
      errorMessage: null,
    };
  }
}
