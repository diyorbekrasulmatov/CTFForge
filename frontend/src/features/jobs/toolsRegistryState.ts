import type { DashboardSummary, ToolStateId, ToolStatus } from "../../types/api";

export type ToolsRegistryUiMode = "loading" | "error" | "empty" | "populated";

export interface ToolsRegistryViewState {
  mode: ToolsRegistryUiMode;
  showErrorPanel: boolean;
  showEmptyState: boolean;
  showToolsGrid: boolean;
}

export function deriveToolsRegistryViewState(params: {
  tools: readonly ToolStatus[];
  loading: boolean;
  error: string | null;
}): ToolsRegistryViewState {
  const { tools, loading, error } = params;
  if (loading && tools.length === 0) {
    return {
      mode: "loading",
      showErrorPanel: false,
      showEmptyState: false,
      showToolsGrid: false,
    };
  }
  if (error !== null && tools.length === 0) {
    return {
      mode: "error",
      showErrorPanel: true,
      showEmptyState: false,
      showToolsGrid: false,
    };
  }
  if (tools.length === 0) {
    return {
      mode: "empty",
      showErrorPanel: false,
      showEmptyState: true,
      showToolsGrid: false,
    };
  }
  return {
    mode: "populated",
    showErrorPanel: error !== null,
    showEmptyState: false,
    showToolsGrid: true,
  };
}

export interface ToolStateDescription {
  state: ToolStateId;
  label: string;
  tone: "success" | "warn" | "danger" | "neutral";
  detail: string | null;
}

const TOOL_STATE_BADGES: Record<ToolStateId, Pick<ToolStateDescription, "label" | "tone">> = {
  ready: { label: "READY", tone: "success" },
  sandbox_unavailable: { label: "SANDBOX UNAVAILABLE", tone: "warn" },
  probe_failed: { label: "CHECK FAILED", tone: "danger" },
  not_installed: { label: "NOT INSTALLED", tone: "neutral" },
};

/** An installed tool is never described as missing; the backend says why it cannot run. */
export function describeToolState(tool: ToolStatus): ToolStateDescription {
  const state: ToolStateId =
    tool.state ??
    (tool.available ? "ready" : tool.binary_path === null ? "not_installed" : "probe_failed");
  return { state, ...TOOL_STATE_BADGES[state], detail: tool.state_detail ?? null };
}

export interface ToolCountsDescription {
  /** Tools the current sandbox status allows to launch, out of all allowlisted tools. */
  runnable: number;
  total: number;
  /** One line that keeps "installed" and "sandbox working" separate. */
  summary: string;
}

export function describeToolCounts(dashboard: DashboardSummary): ToolCountsDescription {
  const { tools_available: installed, tools_total: total } = dashboard.counts;
  const sandbox =
    dashboard.sandbox_active === undefined
      ? ""
      : dashboard.sandbox_active
        ? " · sandbox active"
        : " · sandbox unavailable";
  return {
    runnable: dashboard.counts.tools_runnable ?? installed,
    total,
    summary: `${installed}/${total} tools installed${sandbox}`,
  };
}
