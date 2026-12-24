import type { ToolStatus } from "../../types/api";
import { deriveToolsRegistryViewState } from "./toolsRegistryState";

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

  return passed;
}

const count = runToolsRegistryStateTests();
console.log(`toolsRegistryState unit tests passed: ${count}/4 (covering QA-L-04)`);
