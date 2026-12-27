import type { DashboardSummary, ToolStatus } from "../../types/api";
import {
  deriveToolsRegistryViewState,
  describeToolCounts,
  describeToolState,
} from "./toolsRegistryState";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function makeTool(id: string): ToolStatus {
  return {
    tool_id: id,
    display_name: id.toUpperCase(),
    description: `${id} description`,
    worker_profile: "default",
    requires_file: true,
    available: true,
    binary_path: `/usr/bin/${id}`,
    version: "1.0",
    params_schema: {},
  };
}

export function runToolsRegistryStateTests(): number {
  let passed = 0;

  // 1. Initial loading state
  {
    const st = deriveToolsRegistryViewState({ tools: [], loading: true, error: null });
    assertEqual(st.mode, "loading", "initial loading mode");
    assertEqual(st.showErrorPanel, false, "loading hides error panel");
    assertEqual(st.showEmptyState, false, "loading hides empty state");
    assertEqual(st.showToolsGrid, false, "loading hides grid");
  }
  passed += 1;

  // 2. Error state without prior tools hides EmptyState and shows Retry error panel
  {
    const st = deriveToolsRegistryViewState({
      tools: [],
      loading: false,
      error: "503 Service Unavailable",
    });
    assertEqual(st.mode, "error", "error mode when fetch fails with empty tools");
    assertEqual(st.showErrorPanel, true, "error mode shows Retry error panel");
    assertEqual(st.showEmptyState, false, "error mode never shows fake EmptyState");
    assertEqual(st.showToolsGrid, false, "error mode hides tools grid");
  }
  passed += 1;

  // 3. Legitimate empty catalog after load succeeds shows EmptyState
  {
    const st = deriveToolsRegistryViewState({ tools: [], loading: false, error: null });
    assertEqual(st.mode, "empty", "empty mode when backend returns 0 tools");
    assertEqual(st.showEmptyState, true, "empty mode shows EmptyState");
    assertEqual(st.showErrorPanel, false, "empty mode hides error panel");
  }
  passed += 1;

  // 4. Populated state preserves tools grid even if a refresh error occurs
  {
    const st = deriveToolsRegistryViewState({
      tools: [makeTool("binwalk")],
      loading: false,
      error: "Refresh timeout",
    });
    assertEqual(st.mode, "populated", "populated mode preserves existing tools");
    assertEqual(st.showToolsGrid, true, "populated mode shows tools grid");
    assertEqual(st.showErrorPanel, true, "populated mode surfaces refresh error banner");
    assertEqual(st.showEmptyState, false, "populated mode hides EmptyState");
  }
  passed += 1;

  // 5. An installed tool blocked by the sandbox is never labelled as missing or not installed
  {
    const blocked = describeToolState({
      ...makeTool("readelf"),
      available: false,
      state: "sandbox_unavailable",
      state_detail: "Installed, but blocked because the sandbox is unavailable: bwrap binary not found.",
    });
    assertEqual(blocked.label, "SANDBOX UNAVAILABLE", "sandbox failure has its own label");
    assertEqual(blocked.tone, "warn", "sandbox failure is a warning");
    assertEqual(blocked.detail?.includes("bwrap binary not found"), true, "reason is surfaced");
    const missing = describeToolState({
      ...makeTool("pdfid"),
      available: false,
      binary_path: null,
      state: "not_installed",
    });
    assertEqual(missing.label, "NOT INSTALLED", "absent binary has its own label");
    assertEqual(describeToolState({ ...makeTool("file"), state: "ready" }).label, "READY", "ready label");
  }
  passed += 1;

  // 6. Responses without `state` still separate an absent binary from one that failed its check
  {
    assertEqual(describeToolState(makeTool("file")).state, "ready", "available maps to ready");
    assertEqual(
      describeToolState({ ...makeTool("file"), available: false }).state,
      "probe_failed",
      "binary on disk is not reported as absent",
    );
    assertEqual(
      describeToolState({ ...makeTool("file"), available: false, binary_path: null }).state,
      "not_installed",
      "no binary path maps to not installed",
    );
  }
  passed += 1;

  // 7. Dashboard counts do not claim readiness when the sandbox is down
  {
    const summary = {
      counts: { tools_available: 11, tools_runnable: 0, tools_total: 11 },
      sandbox_active: false,
    } as DashboardSummary;
    const down = describeToolCounts(summary);
    assertEqual(down.runnable, 0, "blocked tools are not runnable");
    assertEqual(down.summary, "11/11 tools installed · sandbox unavailable", "sandbox failure is visible");
    const up = describeToolCounts({
      ...summary,
      counts: { ...summary.counts, tools_available: 10, tools_runnable: 10 },
      sandbox_active: true,
    });
    assertEqual(up.runnable, 10, "runnable count");
    assertEqual(up.summary, "10/11 tools installed · sandbox active", "installed and sandbox shown separately");
  }
  passed += 1;

  return passed;
}

const count = runToolsRegistryStateTests();
console.log(`toolsRegistryState unit tests passed: ${count}/7 (covering QA-L-04 and tool states)`);
