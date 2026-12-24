import {
  applyOpenChallengeNavigation,
  applyTopLevelSectionNavigation,
  applyWorkspaceLabHandoffNavigation,
  type AppWorkspaceNavigationSnapshot,
} from "./appNavigationState";

type TestNavSection =
  | "dashboard"
  | "challenges"
  | "lab-crypto"
  | "lab-forensics"
  | "jobs"
  | "tools"
  | "reports"
  | "settings"
  | "users"
  | "audit";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

function runAppNavigationStateTests(): number {
  let passed = 0;

  const initial: AppWorkspaceNavigationSnapshot<TestNavSection> = {
    activeSection: "dashboard",
    selectedChallengeId: null,
    selectedChallengeInitialTab: "overview",
    roleNotice: null,
  };

  // 1. NEW-AUDIT-04: Dashboard deep-link to "findings" followed by CommandPalette navigation resets tab & challenge selection
  {
    const openedFindings = applyOpenChallengeNavigation(
      initial,
      "challenges",
      "ch-101",
      "findings",
    );
    assertEqual(openedFindings.activeSection, "challenges", "navigated to challenges");
    assertEqual(openedFindings.selectedChallengeId, "ch-101", "challenge selected");
    assertEqual(
      openedFindings.selectedChallengeInitialTab,
      "findings",
      "explicit findings initialTab applied",
    );

    const viaPaletteToCrypto = applyTopLevelSectionNavigation(
      openedFindings,
      "lab-crypto",
      "palette",
    );
    assertEqual(viaPaletteToCrypto.activeSection, "lab-crypto", "palette switched to Crypto Lab");
    assertEqual(
      viaPaletteToCrypto.selectedChallengeId,
      null,
      "palette navigation clears stale selectedChallengeId",
    );
    assertEqual(
      viaPaletteToCrypto.selectedChallengeInitialTab,
      "overview",
      "palette navigation resets stale findings tab back to overview",
    );

    const reopenFromLab = applyOpenChallengeNavigation(
      viaPaletteToCrypto,
      "challenges",
      "ch-202",
    );
    assertEqual(reopenFromLab.activeSection, "challenges", "reopened challenges from lab");
    assertEqual(reopenFromLab.selectedChallengeId, "ch-202", "target challenge opened");
    assertEqual(
      reopenFromLab.selectedChallengeInitialTab,
      "overview",
      "default cross-view open resets initialTab to overview",
    );
  }
  passed += 1;

  // 2. NEW-AUDIT-04: CommandPalette "Go to Challenges" from active "jobs" workspace tab resets to clean list + overview tab
  {
    const openedJobs = applyOpenChallengeNavigation(initial, "challenges", "ch-303", "jobs");
    const viaPaletteToChallenges = applyTopLevelSectionNavigation(
      openedJobs,
      "challenges",
      "palette",
    );
    assertEqual(viaPaletteToChallenges.activeSection, "challenges", "remains in challenges section");
    assertEqual(
      viaPaletteToChallenges.selectedChallengeId,
      null,
      "Go to Challenges via palette returns to challenge list",
    );
    assertEqual(
      viaPaletteToChallenges.selectedChallengeInitialTab,
      "overview",
      "Go to Challenges via palette resets initialTab to overview",
    );
  }
  passed += 1;

  // 3. Sidebar, Dashboard shortcut, and Workspace->Lab handoffs all clear stale workspace tab state and role notices
  {
    const withStaleTabAndNotice: AppWorkspaceNavigationSnapshot<TestNavSection> = {
      activeSection: "challenges",
      selectedChallengeId: "ch-404",
      selectedChallengeInitialTab: "jobs",
      roleNotice: "Stale admin notice",
    };

    const viaSidebar = applyTopLevelSectionNavigation(
      withStaleTabAndNotice,
      "reports",
      "sidebar",
    );
    assertEqual(viaSidebar.activeSection, "reports", "sidebar moved to reports");
    assertEqual(viaSidebar.selectedChallengeId, null, "sidebar cleared selectedChallengeId");
    assertEqual(viaSidebar.selectedChallengeInitialTab, "overview", "sidebar reset initialTab");
    assertEqual(viaSidebar.roleNotice, null, "sidebar cleared roleNotice");

    const viaDashboard = applyTopLevelSectionNavigation(
      withStaleTabAndNotice,
      "jobs",
      "dashboard",
    );
    assertEqual(viaDashboard.selectedChallengeInitialTab, "overview", "dashboard reset initialTab");
    assertEqual(viaDashboard.selectedChallengeId, null, "dashboard cleared selectedChallengeId");

    const viaLabHandoff = applyWorkspaceLabHandoffNavigation(
      withStaleTabAndNotice,
      "lab-forensics",
    );
    assertEqual(viaLabHandoff.activeSection, "lab-forensics", "workspace opened Forensics Lab");
    assertEqual(
      viaLabHandoff.selectedChallengeInitialTab,
      "overview",
      "workspace lab handoff reset initialTab to overview",
    );
    assertEqual(
      viaLabHandoff.selectedChallengeId,
      null,
      "workspace lab handoff cleared selectedChallengeId",
    );
  }
  passed += 1;

  return passed;
}

const totalPassed = runAppNavigationStateTests();
console.log(`appNavigationState unit tests passed: ${totalPassed}/${totalPassed} (covering NEW-AUDIT-04)`);
