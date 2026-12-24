import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ApiClientError, api } from "../../api/client";
import type {
  Challenge,
  DashboardSummary,
  InvestigationGraphResponse,
  JobItem,
  ToolStatus,
} from "../../types/api";

export interface SanitizedUiEvent {
  id: string;
  timestamp: string;
  level: "INFO" | "OK" | "WARN";
  module: string;
  message: string;
}

export interface InterfaceTelemetryValue {
  summary: DashboardSummary | null;
  challenges: Challenge[];
  jobs: JobItem[];
  tools: ToolStatus[];
  graphByChallenge: Record<string, InvestigationGraphResponse>;
  graphLoadingId: string | null;
  loading: boolean;
  error: string | null;
  uiEvents: SanitizedUiEvent[];
  ensureLoaded: () => void;
  ensureChallengePresent: (challengeId: string | null) => void;
  refreshTelemetry: () => Promise<void>;
  ensureChallengeGraph: (challengeId: string, force?: boolean) => Promise<void>;
  recordUiEvent: (level: SanitizedUiEvent["level"], module: string, message: string) => void;
}

const InterfaceTelemetryContext = createContext<InterfaceTelemetryValue | null>(null);

function nowTimeUtc(): string {
  const d = new Date();
  return d.toISOString().slice(11, 19);
}

export function InterfaceTelemetryProvider({
  actorId,
  children,
}: {
  actorId: string | null;
  children: ReactNode;
}) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [graphByChallenge, setGraphByChallenge] = useState<
    Record<string, InvestigationGraphResponse>
  >({});
  const [graphLoadingId, setGraphLoadingId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uiEvents, setUiEvents] = useState<SanitizedUiEvent[]>([]);

  const loadedActorRef = useRef<string | null>(null);
  const inFlightRefreshRef = useRef<Promise<void> | null>(null);
  const inFlightGraphRef = useRef<Map<string, Promise<void>>>(new Map());
  const syncedMissingChallengeRef = useRef<Set<string>>(new Set());
  const graphCacheRef = useRef<Record<string, InvestigationGraphResponse>>({});
  graphCacheRef.current = graphByChallenge;
  const challengesRef = useRef<Challenge[]>([]);
  challengesRef.current = challenges;
  const activeActorRef = useRef<string | null>(actorId);
  activeActorRef.current = actorId;

  const recordUiEvent = useCallback(
    (level: SanitizedUiEvent["level"], module: string, message: string) => {
      const cleanMsg = message.replace(/[\r\n]+/g, " ").slice(0, 220);
      setUiEvents((prev) => [
        {
          id: `ev-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          timestamp: nowTimeUtc(),
          level,
          module: module.slice(0, 18).toUpperCase(),
          message: cleanMsg,
        },
        ...prev.slice(0, 39),
      ]);
    },
    [],
  );

  // Reset all cached telemetry strictly whenever authenticated actor changes or logs out
  useEffect(() => {
    loadedActorRef.current = null;
    inFlightRefreshRef.current = null;
    inFlightGraphRef.current.clear();
    syncedMissingChallengeRef.current.clear();
    setSummary(null);
    setChallenges([]);
    setJobs([]);
    setTools([]);
    setGraphByChallenge({});
    setGraphLoadingId(null);
    setLoading(false);
    setError(null);
    setUiEvents(
      actorId
        ? [
            {
              id: "ev-init",
              timestamp: nowTimeUtc(),
              level: "INFO",
              module: "SESSION",
              message: "Shared UI telemetry synchronized with active operator session.",
            },
          ]
        : [],
    );
  }, [actorId]);

  const refreshTelemetry = useCallback(async () => {
    const targetActor = activeActorRef.current;
    if (!targetActor) return;
    if (inFlightRefreshRef.current) {
      return inFlightRefreshRef.current;
    }

    const task = (async () => {
      setLoading(true);
      setError(null);
      try {
        const [sumRes, chRes, jobsRes, toolsRes] = await Promise.all([
          api.dashboardSummary(),
          api.listChallenges({ limit: 50 }),
          api.listJobs({ limit: 30 }),
          api.listTools(),
        ]);
        if (activeActorRef.current !== targetActor) return;
        loadedActorRef.current = targetActor;
        setSummary(sumRes);
        setChallenges(chRes.items);
        setJobs(jobsRes.items);
        setTools(toolsRes.items);
      } catch (err) {
        if (activeActorRef.current !== targetActor) return;
        setError(err instanceof ApiClientError ? err.message : "Failed to load shared telemetry");
      } finally {
        if (activeActorRef.current === targetActor) {
          setLoading(false);
        }
        inFlightRefreshRef.current = null;
      }
    })();

    inFlightRefreshRef.current = task;
    return task;
  }, []);

  const ensureLoaded = useCallback(() => {
    const targetActor = activeActorRef.current;
    if (!targetActor) return;
    if (loadedActorRef.current === targetActor || inFlightRefreshRef.current) {
      return;
    }
    void refreshTelemetry();
  }, [refreshTelemetry]);

  const ensureChallengePresent = useCallback(
    (challengeId: string | null) => {
      const targetActor = activeActorRef.current;
      if (!targetActor || !challengeId) return;
      if (challengesRef.current.some((c) => c.id === challengeId)) return;
      if (syncedMissingChallengeRef.current.has(challengeId)) return;
      syncedMissingChallengeRef.current.add(challengeId);
      void refreshTelemetry();
    },
    [refreshTelemetry],
  );

  const ensureChallengeGraph = useCallback(
    async (challengeId: string, force = false) => {
      const targetActor = activeActorRef.current;
      if (!targetActor || !challengeId) return;
      if (!force && graphCacheRef.current[challengeId]) return;
      const existing = inFlightGraphRef.current.get(challengeId);
      if (existing) return existing;

      const task = (async () => {
        setGraphLoadingId(challengeId);
        try {
          const graph = await api.getInvestigationGraph(challengeId);
          if (activeActorRef.current !== targetActor) return;
          setGraphByChallenge((prev) => ({ ...prev, [challengeId]: graph }));
        } catch {
          // Keep gracefully non-fatal if graph fails; workspace panel shows detailed error
        } finally {
          inFlightGraphRef.current.delete(challengeId);
          setGraphLoadingId((prev) => (prev === challengeId ? null : prev));
        }
      })();

      inFlightGraphRef.current.set(challengeId, task);
      return task;
    },
    [],
  );

  const value = useMemo<InterfaceTelemetryValue>(
    () => ({
      summary,
      challenges,
      jobs,
      tools,
      graphByChallenge,
      graphLoadingId,
      loading,
      error,
      uiEvents,
      ensureLoaded,
      ensureChallengePresent,
      refreshTelemetry,
      ensureChallengeGraph,
      recordUiEvent,
    }),
    [
      summary,
      challenges,
      jobs,
      tools,
      graphByChallenge,
      graphLoadingId,
      loading,
      error,
      uiEvents,
      ensureLoaded,
      ensureChallengePresent,
      refreshTelemetry,
      ensureChallengeGraph,
      recordUiEvent,
    ],
  );

  return (
    <InterfaceTelemetryContext.Provider value={value}>
      {children}
    </InterfaceTelemetryContext.Provider>
  );
}

export function useInterfaceTelemetry(): InterfaceTelemetryValue {
  const ctx = useContext(InterfaceTelemetryContext);
  if (!ctx) {
    throw new Error("useInterfaceTelemetry must be used inside InterfaceTelemetryProvider");
  }
  return ctx;
}
