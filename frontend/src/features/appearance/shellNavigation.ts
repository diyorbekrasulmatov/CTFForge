import type { HealthResponse, User } from "../../types/api";

export type NavSection =
  | "dashboard"
  | "challenges"
  | "lab-crypto"
  | "lab-forensics"
  | "lab-web"
  | "lab-binary"
  | "jobs"
  | "kb"
  | "reports"
  | "scopes"
  | "tools"
  | "settings"
  | "users"
  | "audit";

export interface EnhancedShellProps {
  user: User;
  health: HealthResponse | undefined;
  activeSection: NavSection;
  selectedChallengeId: string | null;
  onSelectSection: (section: NavSection) => void;
  onOpenChallenge: (challengeId: string) => void;
  onOpenPalette: () => void;
  onOpenShortcuts: () => void;
  onLogout: () => void;
}

export interface ShellNavItem {
  id: NavSection;
  num: string;
  label: string;
  shortLabel: string;
  group: "Operations" | "Labs" | "Platform" | "Admin";
  adminOnly?: boolean;
}

export const SHELL_NAV_ITEMS: readonly ShellNavItem[] = [
  { id: "dashboard", num: "01", label: "Dashboard", shortLabel: "Dashboard", group: "Operations" },
  { id: "challenges", num: "02", label: "Challenges", shortLabel: "Challenges", group: "Operations" },
  { id: "jobs", num: "03", label: "Jobs", shortLabel: "Jobs", group: "Operations" },
  { id: "reports", num: "04", label: "Reports", shortLabel: "Reports", group: "Operations" },
  { id: "lab-crypto", num: "05", label: "Crypto Lab", shortLabel: "Crypto", group: "Labs" },
  { id: "lab-forensics", num: "06", label: "Forensics & Stego", shortLabel: "Forensics", group: "Labs" },
  { id: "lab-web", num: "07", label: "Web Security", shortLabel: "Web", group: "Labs" },
  { id: "lab-binary", num: "08", label: "Binary Analysis", shortLabel: "Binary", group: "Labs" },
  { id: "kb", num: "09", label: "Knowledge Base", shortLabel: "KB Docs", group: "Platform" },
  { id: "tools", num: "10", label: "Tool Registry", shortLabel: "Tools", group: "Platform" },
  { id: "settings", num: "11", label: "Settings", shortLabel: "Settings", group: "Platform" },
  { id: "scopes", num: "12", label: "Scopes", shortLabel: "Scopes", group: "Admin", adminOnly: true },
  { id: "users", num: "13", label: "Users", shortLabel: "Users", group: "Admin", adminOnly: true },
  { id: "audit", num: "14", label: "Audit Log", shortLabel: "Audit", group: "Admin", adminOnly: true },
] as const;

export function getVisibleNavItems(role: string): ShellNavItem[] {
  return SHELL_NAV_ITEMS.filter((it) => !it.adminOnly || role === "admin");
}

export function renderNavBadgeLabel(section: NavSection): string {
  return SHELL_NAV_ITEMS.find((it) => it.id === section)?.label ?? "Workspace";
}
