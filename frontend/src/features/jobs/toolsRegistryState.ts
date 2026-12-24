import type { ToolStatus } from "../../types/api";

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
