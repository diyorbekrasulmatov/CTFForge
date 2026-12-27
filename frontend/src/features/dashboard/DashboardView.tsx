import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowRight,
  ArrowUpRight,
  Binary,
  BookOpen,
  FileSearch,
  FileText,
  Flag,
  Globe2,
  KeyRound,
  Layers3,
  Microscope,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { DashboardSummary, HealthResponse, User } from "../../types/api";
import { Badge, Button, EmptyState, Skeleton } from "../../components/ui/Primitives";
import { useAppearance } from "../appearance/AppearanceContext";
import type { NavSection } from "../appearance/shellNavigation";
import { isPasswordlessLocalMode } from "../auth/localSessionState";
import { describeToolCounts } from "../jobs/toolsRegistryState";
import {
  DashboardLoadController,
  deriveDashboardViewState,
  getDashboardJobBadgeTone,
  type DashboardSnapshotState,
  type DerivedDashboardViewState,
} from "./dashboardState";

export type DashboardChallengeInitialTab = "overview" | "findings" | "jobs";

const LABS = [
  {
    section: "lab-crypto" as NavSection,
    title: "Crypto Lab",
    code: "CRYPTO_MODULE",
    detail: "Cipherchains, RSA & encodings",
    icon: KeyRound,
  },
  {
    section: "lab-forensics" as NavSection,
    title: "Forensics & Stego",
    code: "FORENSICS_MODULE",
    detail: "Entropy, carvers & media analysis",
    icon: Microscope,
  },
  {
    section: "lab-web" as NavSection,
    title: "Web Security",
    code: "WEB_MODULE",
    detail: "HTTP, HAR, JWT & source inspection",
    icon: Globe2,
  },
  {
    section: "lab-binary" as NavSection,
    title: "Binary Analysis",
    code: "BINARY_MODULE",
    detail: "ELF/PE headers, symbols & mitigation",
    icon: Binary,
  },
] as const;

interface SharedDashProps {
  user: User;
  health: HealthResponse | undefined;
  dashState: DashboardSnapshotState;
  derived: DerivedDashboardViewState;
  summary: DashboardSummary | null;
  categoryCounts: Array<[string, number]>;
  passwordless: boolean;
  onRefresh: () => void;
  onNavigate: (section: NavSection) => void;
  onOpenChallenge: (challengeId: string, initialTab?: DashboardChallengeInitialTab) => void;
}

function renderStatusDotColor(status: string): string {
  switch (status) {
    case "solved":
      return "var(--status-ok)";
    case "stuck":
      return "var(--status-warn)";
    case "investigating":
      return "var(--accent-secondary)";
    default:
      return "var(--ink-muted)";
  }
}

function renderSegmentMeter(solved: number, total: number, segments = 20): string {
  if (total <= 0) return `[${".".repeat(segments)}]   0%`;
  const ratio = Math.max(0, Math.min(1, solved / total));
  const filled = Math.round(ratio * segments);
  const pct = String(Math.round(ratio * 100)).padStart(3, " ");
  return `[${"█".repeat(filled)}${"░".repeat(segments - filled)}] ${pct}%`;
}

function DashboardStatesBlock({
  derived,
  loading,
  onRefresh,
  onNavigate,
}: {
  derived: DerivedDashboardViewState;
  loading: boolean;
  onRefresh: () => void;
  onNavigate: (section: NavSection) => void;
}) {
  if (derived.mode === "loading") {
    return (
      <div className="space-y-2 p-4">
        <Skeleton className="h-9 w-full" />
        <Skeleton className="h-9 w-full" />
        <Skeleton className="h-9 w-4/5" />
      </div>
    );
  }
  if (derived.showFatalErrorPanel) {
    return (
      <div className="ui-alert ui-alert-danger m-4 p-4 text-center text-xs">
        <AlertTriangle className="mx-auto mb-2 h-5 w-5" />
        <div className="font-semibold">Unable to load dashboard summary</div>
        <p className="mt-1 opacity-85">
          {derived.errorMessage ?? "The dashboard summary endpoint could not be reached."}
        </p>
        <div className="mt-3 flex justify-center">
          <Button type="button" variant="secondary" disabled={loading} onClick={onRefresh}>
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      </div>
    );
  }
  if (derived.showArchivedOnlyState) {
    return (
      <div className="p-4">
        <EmptyState
          icon={<Archive className="h-5 w-5" />}
          title={`All challenges are archived (${derived.archivedChallengesCount})`}
          description="Archived challenges are excluded from overview metrics. Open Challenges with Include archived enabled to inspect them."
          action={
            <Button variant="secondary" onClick={() => onNavigate("challenges")}>
              View Archived Challenges
            </Button>
          }
        />
      </div>
    );
  }
  return (
    <div className="p-4">
      <EmptyState
        icon={<Flag className="h-5 w-5" />}
        title="No active challenges yet"
        description="Create an investigation workspace to upload artifacts, run confined offline tools, and track evidence."
        action={
          <Button variant="primary" onClick={() => onNavigate("challenges")}>
            Open Challenge Workspaces <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        }
      />
    </div>
  );
}

/* ==========================================================================
   1. OBSIDIAN 2.0 — Engineering Workspace Overview (Linear / Cursor caliber)
   ========================================================================== */
function ObsidianDashboard(p: SharedDashProps) {
  const { user, health, dashState, derived, summary, categoryCounts, passwordless, onRefresh, onNavigate, onOpenChallenge } = p;
  const counts = summary?.counts;
  const toolCounts = summary ? describeToolCounts(summary) : null;
  const solvePct =
    counts && counts.total_challenges > 0
      ? Math.round((100 * counts.solved_challenges) / counts.total_challenges)
      : 0;

  return (
    <div data-testid="dashboard-view" className="space-y-6">
      {/* Crisp Editorial Top Row */}
      <header className="flex flex-wrap items-end justify-between gap-4 border-b pb-4" style={{ borderColor: "var(--border-subtle)" }}>
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.14em]" style={{ color: "var(--ink-muted)" }}>
            Engineering Workspace · {health?.run_mode ?? "local"}
          </div>
          <h1 className="mt-0.5 text-2xl font-semibold tracking-tight sm:text-[1.65rem]">
            Workspace Overview
          </h1>
          <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
            Signed in as <span className="font-mono font-medium" style={{ color: "var(--ink-primary)" }}>{user.username}</span>
            {toolCounts ? ` · ${toolCounts.summary}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={passwordless ? "warn" : "success"}>
            {passwordless ? <ShieldAlert size={12} /> : <ShieldCheck size={12} />}
            {passwordless ? "Local Mode · CSRF Enforced" : "Auth + CSRF Enforced"}
          </Badge>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            <RotateCw size={13} className={dashState.loading ? "animate-spin" : ""} />
            {dashState.loading ? "Refreshing..." : "Refresh"}
          </Button>
          <Button type="button" variant="primary" onClick={() => onNavigate("challenges")}>
            Open Challenges <ArrowRight size={14} />
          </Button>
        </div>
      </header>

      {derived.showErrorBanner ? (
        <div role="alert" className="ui-alert ui-alert-danger flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>Telemetry error:</strong> {derived.errorMessage}
            </span>
          </div>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      {/* Borderless Hairline KPI Ledger */}
      <section
        aria-label="Workspace telemetry ledger"
        className="grid grid-cols-1 overflow-hidden border sm:grid-cols-2 lg:grid-cols-4"
        style={{
          borderRadius: "var(--radius-md)",
          borderColor: "var(--border-subtle)",
          background: "var(--surface-subtle)",
        }}
      >
        {/* 1. Completion */}
        <div className="flex flex-col justify-between border-b p-4 sm:border-r lg:border-b-0" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
            <span>Solve Progress</span>
            <span className="font-mono">{counts ? `${solvePct}%` : "—"}</span>
          </div>
          {derived.showMetricSkeletons ? (
            <Skeleton className="mt-3 h-8 w-24" />
          ) : (
            <div className="mt-2.5 flex items-baseline gap-1.5 font-mono">
              <span className="text-2xl font-semibold" style={{ color: "var(--ink-primary)" }}>
                {counts?.solved_challenges ?? "—"}
              </span>
              <span className="text-xs" style={{ color: "var(--ink-muted)" }}>
                / {counts?.total_challenges ?? "—"} solved
              </span>
            </div>
          )}
          <div className="mt-3 h-1 w-full overflow-hidden rounded-full" style={{ background: "var(--surface-hover)" }}>
            <div
              className="h-full rounded-full transition-[width] duration-200"
              style={{
                width: `${solvePct}%`,
                background: "var(--accent-secondary)",
              }}
            />
          </div>
        </div>

        {/* 2. Active Challenges */}
        <div className="flex flex-col justify-between border-b p-4 lg:border-b-0 lg:border-r" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
            <span>Active Challenges</span>
            <Layers3 className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
          </div>
          {derived.showMetricSkeletons ? (
            <Skeleton className="mt-3 h-8 w-16" />
          ) : (
            <div className="mt-2.5 font-mono text-2xl font-semibold" style={{ color: "var(--ink-primary)" }}>
              {counts?.active_challenges ?? "—"}
            </div>
          )}
          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
            {categoryCounts.length > 0 ? (
              categoryCounts.slice(0, 3).map(([cat, n]) => (
                <span
                  key={cat}
                  className="rounded px-1.5 py-0.5 font-mono text-[10px]"
                  style={{ background: "var(--surface-elevated)", color: "var(--ink-secondary)" }}
                >
                  {cat}:{n}
                </span>
              ))
            ) : (
              <span>{derived.showMetricValues ? "No active categories" : "Unavailable"}</span>
            )}
          </div>
        </div>

        {/* 3. Flags & Evidence */}
        <div className="flex flex-col justify-between border-b p-4 sm:border-b-0 sm:border-r" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
            <span>Flag Vault</span>
            <Flag className="h-3.5 w-3.5" style={{ color: "var(--status-ok)" }} />
          </div>
          {derived.showMetricSkeletons ? (
            <Skeleton className="mt-3 h-8 w-16" />
          ) : (
            <div className="mt-2.5 font-mono text-2xl font-semibold" style={{ color: "var(--ink-primary)" }}>
              {counts?.confirmed_flags ?? "—"}
            </div>
          )}
          <p className="mt-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
            {counts ? `${counts.flag_candidates} candidates · ${counts.total_findings} findings` : "Unavailable"}
          </p>
        </div>

        {/* 4. Jobs & Tools */}
        <div className="flex flex-col justify-between p-4">
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
            <span>Execution &amp; Tools</span>
            <Wrench className="h-3.5 w-3.5" style={{ color: "var(--status-warn)" }} />
          </div>
          {derived.showMetricSkeletons ? (
            <Skeleton className="mt-3 h-8 w-20" />
          ) : (
            <div className="mt-2.5 font-mono text-2xl font-semibold" style={{ color: "var(--ink-primary)" }}>
              {toolCounts ? `${toolCounts.runnable}/${toolCounts.total}` : "—"}
            </div>
          )}
          <p className="mt-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
            {counts ? `${counts.total_jobs} jobs · backend ${health?.job_backend ?? "inline"}` : "Unavailable"}
          </p>
        </div>
      </section>

      {/* Asymmetric Primary Workspace Grid */}
      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1.65fr)_minmax(0,1fr)]">
        {/* Left: Active Challenges Table & Recent Findings */}
        <div className="min-w-0 space-y-5">
          <section
            aria-label="Recent challenges"
            className="overflow-hidden border"
            style={{
              borderRadius: "var(--radius-md)",
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
            }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
            >
              <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>
                <Layers3 className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
                <span>Active Investigation Queue</span>
              </div>
              <button
                type="button"
                onClick={() => onNavigate("challenges")}
                className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                style={{ color: "var(--accent-secondary)" }}
              >
                <span>All challenges</span>
                <ArrowUpRight className="h-3 w-3" />
              </button>
            </div>

            {!summary || derived.mode !== "populated" ? (
              <DashboardStatesBlock
                derived={derived}
                loading={dashState.loading}
                onRefresh={onRefresh}
                onNavigate={onNavigate}
              />
            ) : (
              <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {summary.recent_challenges.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => onOpenChallenge(c.id)}
                    className="group flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-[var(--surface-hover)]"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span className="flex min-w-0 items-center gap-3">
                      <span
                        aria-hidden="true"
                        className="h-2 w-2 shrink-0 rounded-full"
                        style={{ background: renderStatusDotColor(c.status) }}
                      />
                      <span className="min-w-0">
                        <span className="block truncate text-xs font-medium" style={{ color: "var(--ink-primary)" }}>
                          {c.title}
                        </span>
                        <span className="block font-mono text-[10px] uppercase tracking-wide" style={{ color: "var(--ink-muted)" }}>
                          {c.category}
                        </span>
                      </span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2.5">
                      <Badge tone={c.status === "solved" ? "success" : c.status === "stuck" ? "warn" : "neutral"}>
                        {c.status}
                      </Badge>
                      <ArrowRight
                        className="h-3.5 w-3.5 opacity-40 transition-transform group-hover:translate-x-0.5 group-hover:opacity-100"
                        style={{ color: "var(--ink-secondary)" }}
                      />
                    </span>
                  </button>
                ))}
              </div>
            )}
          </section>

          {summary && summary.recent_findings.length > 0 ? (
            <section
              aria-label="Recent findings"
              className="overflow-hidden border"
              style={{
                borderRadius: "var(--radius-md)",
                borderColor: "var(--border-subtle)",
                background: "var(--surface-subtle)",
              }}
            >
              <div
                className="flex items-center justify-between border-b px-4 py-2.5"
                style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
              >
                <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>
                  <FileSearch className="h-3.5 w-3.5" style={{ color: "var(--status-ok)" }} />
                  <span>Recent Findings</span>
                </div>
                <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                  {summary.recent_findings.length} shown
                </span>
              </div>
              <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {summary.recent_findings.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => onOpenChallenge(f.challenge_id, "findings")}
                    className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-[var(--surface-hover)]"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span className="min-w-0 truncate text-xs" style={{ color: "var(--ink-primary)" }}>
                      {f.title}
                    </span>
                    <Badge tone={f.severity === "high" || f.severity === "critical" ? "danger" : "cyan"}>
                      {f.severity}
                    </Badge>
                  </button>
                ))}
              </div>
            </section>
          ) : null}
        </div>

        {/* Right: Quick Labs & Background Jobs */}
        <div className="min-w-0 space-y-5">
          <section
            aria-label="Analysis labs"
            className="overflow-hidden border"
            style={{
              borderRadius: "var(--radius-md)",
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
            }}
          >
            <div
              className="border-b px-4 py-2.5 text-xs font-semibold"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)", color: "var(--ink-primary)" }}
            >
              Analysis Labs
            </div>
            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {LABS.map(({ section, title, detail, icon: Icon }) => (
                <button
                  key={section}
                  type="button"
                  onClick={() => onNavigate(section)}
                  className="group flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-[var(--surface-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="flex min-w-0 items-center gap-3">
                    <span
                      className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border"
                      style={{
                        borderColor: "var(--border-default)",
                        background: "var(--surface-elevated)",
                        color: "var(--accent-secondary)",
                      }}
                    >
                      <Icon className="h-4 w-4" />
                    </span>
                    <span className="min-w-0">
                      <span className="block truncate text-xs font-medium" style={{ color: "var(--ink-primary)" }}>
                        {title}
                      </span>
                      <span className="block truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {detail}
                      </span>
                    </span>
                  </span>
                  <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-45 group-hover:opacity-100" style={{ color: "var(--ink-secondary)" }} />
                </button>
              ))}
            </div>
          </section>

          <section
            aria-label="Recent background jobs"
            className="overflow-hidden border"
            style={{
              borderRadius: "var(--radius-md)",
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
            }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
            >
              <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>
                <Activity className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
                <span>Background Jobs</span>
              </div>
              <button
                type="button"
                onClick={() => onNavigate("jobs")}
                className="text-[11px] hover:underline"
                style={{ color: "var(--accent-secondary)" }}
              >
                Queue
              </button>
            </div>
            {summary && summary.recent_jobs.length > 0 ? (
              <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {summary.recent_jobs.map((j) => (
                  <button
                    key={j.id}
                    type="button"
                    onClick={() => onOpenChallenge(j.challenge_id, "jobs")}
                    className="flex w-full items-center justify-between gap-2 px-4 py-2.5 text-left transition-colors hover:bg-[var(--surface-hover)]"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <span className="min-w-0 font-mono text-xs" style={{ color: "var(--ink-primary)" }}>
                      {j.tool_id}
                      {j.exit_code !== null ? (
                        <span className="ml-2 text-[10px]" style={{ color: "var(--ink-muted)" }}>
                          exit={j.exit_code}
                        </span>
                      ) : null}
                    </span>
                    <Badge tone={getDashboardJobBadgeTone(j.status)}>{j.status}</Badge>
                  </button>
                ))}
              </div>
            ) : (
              <div className="px-4 py-5 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
                No background jobs recorded yet.
              </div>
            )}
          </section>

          <div
            className="flex flex-wrap items-center gap-2 border p-3"
            style={{
              borderRadius: "var(--radius-md)",
              borderColor: "var(--border-subtle)",
              background: "var(--surface-base)",
            }}
          >
            <Button type="button" variant="ghost" className="text-xs" onClick={() => onNavigate("tools")}>
              <Wrench className="h-3.5 w-3.5" /> Tools
            </Button>
            <Button type="button" variant="ghost" className="text-xs" onClick={() => onNavigate("kb")}>
              <BookOpen className="h-3.5 w-3.5" /> Knowledge Base
            </Button>
            <Button type="button" variant="ghost" className="text-xs" onClick={() => onNavigate("reports")}>
              <FileText className="h-3.5 w-3.5" /> Reports
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ==========================================================================
   2. PARADOX 2.0 — Native Forge Manager OS Application
   ========================================================================== */
function ParadoxDashboard(p: SharedDashProps) {
  const { user, dashState, derived, summary, passwordless, onRefresh, onNavigate, onOpenChallenge } = p;
  const counts = summary?.counts;
  const toolCounts = summary ? describeToolCounts(summary) : null;
  const ratio =
    counts && counts.total_challenges > 0
      ? Math.round((100 * counts.solved_challenges) / counts.total_challenges)
      : 0;

  const osApps = [
    {
      section: "challenges" as NavSection,
      title: "Challenge Manager",
      stat: counts ? `${counts.active_challenges} active` : "Workspace",
      icon: Flag,
    },
    ...LABS.map((lab) => ({
      section: lab.section,
      title: lab.title,
      stat: "Offline Engine",
      icon: lab.icon,
    })),
    {
      section: "tools" as NavSection,
      title: "Tool Registry",
      stat: toolCounts ? `${toolCounts.runnable}/${toolCounts.total} can run` : "Confinement",
      icon: Wrench,
    },
    {
      section: "kb" as NavSection,
      title: "Knowledge Base",
      stat: "FTS5 + Graph",
      icon: BookOpen,
    },
    {
      section: "reports" as NavSection,
      title: "Reports & Export",
      stat: counts ? `${counts.confirmed_flags} flags` : "Writeups",
      icon: FileText,
    },
  ];

  return (
    <div data-testid="dashboard-view" className="space-y-3">
      {/* Forge Manager System Strip */}
      <header
        className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5"
        style={{
          borderColor: "var(--border-default)",
          background: "var(--surface-base)",
        }}
      >
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.16em]" style={{ color: "var(--accent-primary)" }}>
            PARADOX // FORGE_MANAGER.APP
          </div>
          <h1 className="mt-0.5 text-lg font-semibold tracking-tight">Forge Manager</h1>
          <p className="text-[11px]" style={{ color: "var(--ink-secondary)" }}>
            Session <span className="font-mono">{user.username}</span> ·{" "}
            {counts ? `${counts.solved_challenges}/${counts.total_challenges} solved (${ratio}%)` : "Syncing state"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={passwordless ? "warn" : "success"}>
            {passwordless ? <ShieldAlert size={12} /> : <ShieldCheck size={12} />}
            {passwordless ? "Local Mode · CSRF Enforced" : "Auth + CSRF Enforced"}
          </Badge>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            <RotateCw size={13} className={dashState.loading ? "animate-spin" : ""} />
            {dashState.loading ? "Syncing..." : "Refresh"}
          </Button>
        </div>
      </header>

      {derived.showErrorBanner ? (
        <div role="alert" className="ui-alert ui-alert-danger flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
          <span>Telemetry error: {derived.errorMessage}</span>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            Retry
          </Button>
        </div>
      ) : null}

      {/* Compact OS Telemetry Strip */}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        {[
          { label: "Solved Ratio", value: counts ? `${ratio}%` : "—", sub: counts ? `${counts.solved_challenges} of ${counts.total_challenges}` : "Pending" },
          { label: "Active Targets", value: counts?.active_challenges ?? "—", sub: counts ? `${counts.total_findings} findings` : "Pending" },
          { label: "Confirmed Flags", value: counts?.confirmed_flags ?? "—", sub: counts ? `${counts.flag_candidates} candidates` : "Pending" },
          { label: "Confined Tools", value: toolCounts ? `${toolCounts.runnable}/${toolCounts.total}` : "—", sub: counts ? `${counts.total_jobs} jobs` : "Pending" },
        ].map((item) => (
          <div
            key={item.label}
            className="rounded-lg border px-3 py-2.5"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-base)",
            }}
          >
            <div className="font-mono text-[10px] uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
              {item.label}
            </div>
            {derived.showMetricSkeletons ? (
              <Skeleton className="mt-2 h-6 w-14" />
            ) : (
              <div className="mt-1 font-mono text-lg font-semibold" style={{ color: "var(--accent-primary)" }}>
                {item.value}
              </div>
            )}
            <div className="text-[11px]" style={{ color: "var(--ink-secondary)" }}>
              {item.sub}
            </div>
          </div>
        ))}
      </div>

      {/* Native OS Applications Deck */}
      <section aria-label="OS Applications">
        <div className="mb-2 flex items-center justify-between">
          <h2 className="font-mono text-[10px] uppercase tracking-[0.14em]" style={{ color: "var(--ink-muted)" }}>
            System Applications
          </h2>
        </div>
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          {osApps.map(({ section, title, stat, icon: Icon }) => (
            <button
              key={section}
              type="button"
              onClick={() => onNavigate(section)}
              className="group flex items-center gap-2.5 rounded-lg border p-2.5 text-left transition-colors hover:border-[var(--accent-primary)] hover:bg-[var(--surface-hover)]"
              style={{
                borderColor: "var(--border-default)",
                background: "var(--surface-base)",
              }}
            >
              <span
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border"
                style={{
                  borderColor: "var(--border-default)",
                  background: "var(--accent-primary-soft)",
                  color: "var(--accent-primary)",
                }}
              >
                <Icon className="h-4 w-4" />
              </span>
              <span className="min-w-0">
                <span className="block truncate text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>
                  {title}
                </span>
                <span className="block truncate font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                  {stat}
                </span>
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Active Investigations & Recent Output inside Forge Manager */}
      <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
        <section
          className="overflow-hidden rounded-lg border"
          style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
        >
          <div
            className="flex items-center justify-between border-b px-3.5 py-2 font-mono text-[10px] uppercase tracking-wider"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            <span>Challenge Desktops</span>
            <button
              type="button"
              onClick={() => onNavigate("challenges")}
              style={{ color: "var(--accent-primary)" }}
            >
              Open Manager →
            </button>
          </div>
          {!summary || derived.mode !== "populated" ? (
            <DashboardStatesBlock
              derived={derived}
              loading={dashState.loading}
              onRefresh={onRefresh}
              onNavigate={onNavigate}
            />
          ) : (
            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {summary.recent_challenges.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => onOpenChallenge(c.id)}
                  className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left hover:bg-[var(--surface-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="min-w-0">
                    <span className="block truncate text-xs font-medium" style={{ color: "var(--ink-primary)" }}>
                      {c.title}
                    </span>
                    <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                      {c.category}
                    </span>
                  </span>
                  <Badge tone={c.status === "solved" ? "success" : c.status === "stuck" ? "warn" : "neutral"}>
                    {c.status}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </section>

        <section
          className="overflow-hidden rounded-lg border"
          style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
        >
          <div
            className="flex items-center justify-between border-b px-3.5 py-2 font-mono text-[10px] uppercase tracking-wider"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            <span>Evidence &amp; Execution</span>
            <button
              type="button"
              onClick={() => onNavigate("jobs")}
              style={{ color: "var(--accent-primary)" }}
            >
              Jobs →
            </button>
          </div>
          {summary && (summary.recent_findings.length > 0 || summary.recent_jobs.length > 0) ? (
            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {summary.recent_findings.slice(0, 4).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => onOpenChallenge(f.challenge_id, "findings")}
                  className="flex w-full items-center justify-between gap-2 px-3.5 py-2 text-left text-xs hover:bg-[var(--surface-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="truncate" style={{ color: "var(--ink-primary)" }}>{f.title}</span>
                  <Badge tone={f.severity === "high" || f.severity === "critical" ? "danger" : "cyan"}>{f.severity}</Badge>
                </button>
              ))}
              {summary.recent_jobs.slice(0, 4).map((j) => (
                <button
                  key={j.id}
                  type="button"
                  onClick={() => onOpenChallenge(j.challenge_id, "jobs")}
                  className="flex w-full items-center justify-between gap-2 px-3.5 py-2 text-left font-mono text-xs hover:bg-[var(--surface-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="truncate" style={{ color: "var(--ink-primary)" }}>{j.tool_id}</span>
                  <Badge tone={getDashboardJobBadgeTone(j.status)}>{j.status}</Badge>
                </button>
              ))}
            </div>
          ) : (
            <div
              className="flex min-h-[10rem] items-center justify-center px-4 py-6 text-center text-xs"
              style={{ color: "var(--ink-muted)" }}
            >
              Findings and job runs appear here automatically as challenges progress.
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

/* ==========================================================================
   3. GHOST PROTOCOL 2.0 — Structured Terminal Telemetry View
   ========================================================================== */
function GhostDashboard(p: SharedDashProps) {
  const { user, health, dashState, derived, summary, passwordless, onRefresh, onNavigate, onOpenChallenge } = p;
  const counts = summary?.counts;
  const toolCounts = summary ? describeToolCounts(summary) : null;

  const telemetryRows = [
    ["SOLVED", counts ? `${counts.solved_challenges} / ${counts.total_challenges}` : "—"],
    ["ACTIVE_QUEUE", counts ? String(counts.active_challenges) : "—"],
    ["FLAGS_CONFIRMED", counts ? String(counts.confirmed_flags) : "—"],
    ["FLAG_CANDIDATES", counts ? String(counts.flag_candidates) : "—"],
    ["BACKGROUND_JOBS", counts ? String(counts.total_jobs) : "—"],
    ["TOOLS_RUNNABLE", toolCounts ? `${toolCounts.runnable} / ${toolCounts.total}` : "—"],
    ["FINDINGS_LOGGED", counts ? String(counts.total_findings) : "—"],
    ["JOB_BACKEND", health?.job_backend ?? "inline"],
  ] as const;

  return (
    <div data-testid="dashboard-view" className="space-y-4 font-mono">
      {/* Terminal Header */}
      <header
        className="flex flex-wrap items-center justify-between gap-3 border px-4 py-3"
        style={{
          borderColor: "var(--border-default)",
          background: "var(--surface-base)",
        }}
      >
        <div>
          <div className="text-[10px] tracking-[0.14em]" style={{ color: "var(--ink-muted)" }}>
            [UNIT: DASHBOARD] · OPERATOR={user.username.toUpperCase()} · MODE={(health?.run_mode ?? "local").toUpperCase()}
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-wide" style={{ color: "var(--accent-primary)" }}>
            SYS // OVERVIEW
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={passwordless ? "warn" : "success"}>
            {passwordless ? "Local Mode · CSRF Enforced" : "Auth + CSRF Enforced"}
          </Badge>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            <RotateCw size={12} className={dashState.loading ? "animate-spin" : ""} />
            {dashState.loading ? "SYNC..." : "Refresh"}
          </Button>
          <Button type="button" variant="primary" onClick={() => onNavigate("challenges")}>
            OPEN_WORKSPACES
          </Button>
        </div>
      </header>

      {derived.showErrorBanner ? (
        <div role="alert" className="ui-alert ui-alert-danger flex items-center justify-between gap-2 px-3 py-2 text-xs">
          <span>[ERR] {derived.errorMessage}</span>
          <Button type="button" variant="secondary" disabled={dashState.loading} onClick={onRefresh}>
            Retry
          </Button>
        </div>
      ) : null}

      {/* Telemetry & Segmented Completion Block */}
      <section
        aria-label="System telemetry"
        className="border p-4"
        style={{
          borderColor: "var(--border-default)",
          background: "var(--surface-subtle)",
        }}
      >
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b pb-2.5 text-xs" style={{ borderColor: "var(--border-subtle)" }}>
          <span style={{ color: "var(--ink-secondary)" }}>CHALLENGE_COMPLETION</span>
          <span className="font-bold tracking-wider" style={{ color: "var(--accent-primary)" }}>
            {counts ? renderSegmentMeter(counts.solved_challenges, counts.total_challenges) : "[....................] ---%"}
          </span>
        </div>

        {derived.showMetricSkeletons ? (
          <div className="grid gap-2 sm:grid-cols-2">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-full" />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-x-8 gap-y-1.5 text-xs sm:grid-cols-2">
            {telemetryRows.map(([k, v]) => (
              <div key={k} className="flex items-center justify-between border-b border-dotted py-1" style={{ borderColor: "var(--border-subtle)" }}>
                <span style={{ color: "var(--ink-muted)" }}>{k}</span>
                <span className="font-semibold" style={{ color: "var(--ink-primary)" }}>{v}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Lab Modules & Challenge Queue Split */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.45fr)]">
        <section
          aria-label="Lab modules"
          className="border"
          style={{ borderColor: "var(--border-default)", background: "var(--surface-base)" }}
        >
          <div
            className="border-b px-3.5 py-2 text-[11px] font-bold tracking-wider"
            style={{ borderColor: "var(--border-subtle)", color: "var(--accent-secondary)" }}
          >
            // LAB_MODULES
          </div>
          <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {LABS.map(({ section, code, detail }) => (
              <button
                key={section}
                type="button"
                onClick={() => onNavigate(section)}
                className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs transition-colors hover:bg-[var(--surface-hover)]"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <span className="min-w-0">
                  <span className="block font-semibold" style={{ color: "var(--accent-primary)" }}>
                    {code}
                  </span>
                  <span className="block truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    {detail}
                  </span>
                </span>
                <span className="shrink-0 text-[10px]" style={{ color: "var(--ink-secondary)" }}>
                  [EXEC →]
                </span>
              </button>
            ))}
          </div>
        </section>

        <section
          aria-label="Challenge queue"
          className="border"
          style={{ borderColor: "var(--border-default)", background: "var(--surface-base)" }}
        >
          <div
            className="flex items-center justify-between border-b px-3.5 py-2 text-[11px] font-bold tracking-wider"
            style={{ borderColor: "var(--border-subtle)", color: "var(--accent-secondary)" }}
          >
            <span>// CHALLENGE_QUEUE</span>
            <button
              type="button"
              onClick={() => onNavigate("challenges")}
              style={{ color: "var(--accent-primary)" }}
            >
              [LIST_ALL]
            </button>
          </div>
          {!summary || derived.mode !== "populated" ? (
            <DashboardStatesBlock
              derived={derived}
              loading={dashState.loading}
              onRefresh={onRefresh}
              onNavigate={onNavigate}
            />
          ) : (
            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {summary.recent_challenges.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => onOpenChallenge(c.id)}
                  className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left text-xs hover:bg-[var(--surface-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span className="min-w-0">
                    <span className="block truncate font-semibold" style={{ color: "var(--ink-primary)" }}>
                      {c.title}
                    </span>
                    <span className="text-[10px]" style={{ color: "var(--ink-muted)" }}>
                      CAT={c.category.toUpperCase()}
                    </span>
                  </span>
                  <Badge tone={c.status === "solved" ? "success" : c.status === "stuck" ? "warn" : "neutral"}>
                    {c.status}
                  </Badge>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Findings & Jobs Real Event Table */}
      {summary && (summary.recent_findings.length > 0 || summary.recent_jobs.length > 0) ? (
        <section
          aria-label="Recent findings and job events"
          className="border"
          style={{ borderColor: "var(--border-default)", background: "var(--surface-base)" }}
        >
          <div
            className="border-b px-3.5 py-2 text-[11px] font-bold tracking-wider"
            style={{ borderColor: "var(--border-subtle)", color: "var(--accent-secondary)" }}
          >
            // TELEMETRY_RECORDS (FINDINGS &amp; JOBS)
          </div>
          <div className="divide-y text-xs" style={{ borderColor: "var(--border-subtle)" }}>
            {summary.recent_findings.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => onOpenChallenge(f.challenge_id, "findings")}
                className="flex w-full items-center justify-between gap-2 px-3.5 py-2 text-left hover:bg-[var(--surface-hover)]"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <span className="truncate">
                  <span className="mr-2" style={{ color: "var(--accent-primary)" }}>[FINDING]</span>
                  {f.title}
                </span>
                <Badge tone={f.severity === "high" || f.severity === "critical" ? "danger" : "cyan"}>{f.severity}</Badge>
              </button>
            ))}
            {summary.recent_jobs.map((j) => (
              <button
                key={j.id}
                type="button"
                onClick={() => onOpenChallenge(j.challenge_id, "jobs")}
                className="flex w-full items-center justify-between gap-2 px-3.5 py-2 text-left hover:bg-[var(--surface-hover)]"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <span className="truncate">
                  <span className="mr-2" style={{ color: "var(--accent-secondary)" }}>[JOB]</span>
                  {j.tool_id} {j.exit_code !== null ? `(exit=${j.exit_code})` : ""}
                </span>
                <Badge tone={getDashboardJobBadgeTone(j.status)}>{j.status}</Badge>
              </button>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}

/* ==========================================================================
   Shared Controller Entrypoint
   ========================================================================== */
export function DashboardView({
  user,
  health,
  onNavigate,
  onOpenChallenge,
}: {
  user: User;
  health: HealthResponse | undefined;
  onNavigate: (section: NavSection) => void;
  onOpenChallenge: (challengeId: string, initialTab?: DashboardChallengeInitialTab) => void;
}) {
  const { interfaceId } = useAppearance();
  const [dashState, setDashState] = useState<DashboardSnapshotState>({
    summary: null,
    loading: true,
    error: null,
  });
  const controllerRef = useRef<DashboardLoadController | null>(null);

  if (controllerRef.current === null) {
    controllerRef.current = new DashboardLoadController({
      fetchSummary: () => api.dashboardSummary(),
      extractErrorMessage: (err) =>
        err instanceof ApiClientError ? err.message : "Failed to load dashboard overview",
      onStateChange: setDashState,
    });
  }

  useEffect(() => {
    controllerRef.current?.mount();
    controllerRef.current?.reset();
    void controllerRef.current?.load();
    return () => {
      controllerRef.current?.dispose();
    };
  }, [user.id]);

  const derived = deriveDashboardViewState(dashState);
  const summary = dashState.summary;
  const passwordless = isPasswordlessLocalMode(health);

  const categories = new Map<string, number>();
  for (const challenge of summary?.recent_challenges ?? []) {
    categories.set(challenge.category, (categories.get(challenge.category) ?? 0) + 1);
  }
  const categoryCounts = [...categories].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  const shared: SharedDashProps = {
    user,
    health,
    dashState,
    derived,
    summary,
    categoryCounts,
    passwordless,
    onRefresh: () => void controllerRef.current?.load(),
    onNavigate,
    onOpenChallenge,
  };

  if (interfaceId === "paradox") {
    return <ParadoxDashboard {...shared} />;
  }
  if (interfaceId === "ghost") {
    return <GhostDashboard {...shared} />;
  }
  return <ObsidianDashboard {...shared} />;
}
