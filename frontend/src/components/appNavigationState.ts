export type WorkspaceInitialTab = "overview" | "findings" | "jobs";

export type TopLevelNavigationSource = "palette" | "sidebar" | "dashboard";

export interface AppWorkspaceNavigationSnapshot<TSection extends string = string> {
  activeSection: TSection;
  selectedChallengeId: string | null;
  selectedChallengeInitialTab: WorkspaceInitialTab;
  roleNotice: string | null;
}

export function applyTopLevelSectionNavigation<TSection extends string>(
  _prev: AppWorkspaceNavigationSnapshot<TSection>,
  nextSection: TSection,
  _source: TopLevelNavigationSource,
): AppWorkspaceNavigationSnapshot<TSection> {
  return {
    activeSection: nextSection,
    selectedChallengeId: null,
    selectedChallengeInitialTab: "overview",
    roleNotice: null,
  };
}

export function applyOpenChallengeNavigation<TSection extends string>(
  _prev: AppWorkspaceNavigationSnapshot<TSection>,
  challengesSection: TSection,
  challengeId: string,
  initialTab: WorkspaceInitialTab = "overview",
): AppWorkspaceNavigationSnapshot<TSection> {
  return {
    activeSection: challengesSection,
    selectedChallengeId: challengeId,
    selectedChallengeInitialTab: initialTab,
    roleNotice: null,
  };
}

export function applyWorkspaceLabHandoffNavigation<TSection extends string>(
  _prev: AppWorkspaceNavigationSnapshot<TSection>,
  labSection: TSection,
): AppWorkspaceNavigationSnapshot<TSection> {
  return {
    activeSection: labSection,
    selectedChallengeId: null,
    selectedChallengeInitialTab: "overview",
    roleNotice: null,
  };
}
