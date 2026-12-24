import type { ReportExportResponse, WriteupItem } from "../../types/api";

export type WriteupOpStatus = "idle" | "saving" | "exporting";

export interface PersistedWriteupBaseline {
  persisted: boolean;
  version: number | null;
  updatedAt: string | null;
  title: string;
  contentMarkdown: string;
  lessonsLearned: string;
  includeFlagExplicit: boolean;
}

export interface WriteupDraftFields {
  title: string;
  contentMarkdown: string;
  lessonsLearned: string;
  includeFlag: boolean;
}

export function resolveEffectiveWriteupTitle(rawTitle: string, challengeTitle: string): string {
  const trimmed = rawTitle.trim();
  if (trimmed) {
    return trimmed;
  }
  const fallbackChallenge = challengeTitle.trim() || "Challenge";
  return `${fallbackChallenge} — Writeup`;
}

export function buildWriteupBaselineFromApi(
  writeup: WriteupItem | null,
  defaultTitle: string | undefined,
  challengeTitle: string,
): PersistedWriteupBaseline {
  if (writeup) {
    return {
      persisted: true,
      version: writeup.version,
      updatedAt: writeup.updated_at,
      title: writeup.title,
      contentMarkdown: writeup.content_markdown,
      lessonsLearned: writeup.lessons_learned,
      includeFlagExplicit: false,
    };
  }
  return {
    persisted: false,
    version: null,
    updatedAt: null,
    title: (defaultTitle && defaultTitle.trim()) || `${challengeTitle} — Writeup`,
    contentMarkdown: "",
    lessonsLearned: "",
    includeFlagExplicit: false,
  };
}

export function buildWriteupBaselineFromSaved(saved: WriteupItem): PersistedWriteupBaseline {
  return {
    persisted: true,
    version: saved.version,
    updatedAt: saved.updated_at,
    title: saved.title,
    contentMarkdown: saved.content_markdown,
    lessonsLearned: saved.lessons_learned,
    includeFlagExplicit: false,
  };
}

export function createInitialIncludeFlagOptIn(): boolean {
  return false;
}

export function isWriteupDraftDirty(
  draft: Pick<WriteupDraftFields, "title" | "contentMarkdown" | "lessonsLearned">,
  baseline: PersistedWriteupBaseline | null,
  challengeTitle: string,
): boolean {
  const effectiveTitle = resolveEffectiveWriteupTitle(draft.title, challengeTitle);
  if (!baseline) {
    return (
      Boolean(draft.title.trim()) ||
      draft.contentMarkdown.length > 0 ||
      draft.lessonsLearned.length > 0
    );
  }
  if (!baseline.persisted) {
    return (
      effectiveTitle !== baseline.title ||
      draft.contentMarkdown !== "" ||
      draft.lessonsLearned !== ""
    );
  }
  return (
    effectiveTitle !== baseline.title ||
    draft.contentMarkdown !== baseline.contentMarkdown ||
    draft.lessonsLearned !== baseline.lessonsLearned
  );
}

/**
 * Synchronous, token-scoped in-flight guard preventing duplicate concurrent Save/Export
 * clicks while ensuring a completed stale challenge operation cannot unlock a newer challenge's lock.
 */
export class WriteupOperationGuard {
  private activeToken = 0;
  private busy = false;

  isBusy(): boolean {
    return this.busy;
  }

  tryAcquire(): number | null {
    if (this.busy) {
      return null;
    }
    this.busy = true;
    this.activeToken += 1;
    return this.activeToken;
  }

  ownsToken(token: number): boolean {
    return this.busy && this.activeToken === token;
  }

  release(token: number): void {
    if (this.activeToken === token) {
      this.busy = false;
    }
  }

  resetForChallengeSwitch(): void {
    this.activeToken += 1;
    this.busy = false;
  }
}

export interface WriteupFlowApiDeps {
  upsertWriteup: (
    challengeId: string,
    payload: {
      title: string;
      content_markdown: string;
      lessons_learned: string;
      include_flag_explicit: boolean;
    },
  ) => Promise<WriteupItem>;
  exportChallengeReport: (
    challengeId: string,
    payload: { include_flag: boolean; lessons_learned?: string },
  ) => Promise<ReportExportResponse>;
  extractErrorMessage: (err: unknown, fallback: string) => string;
}

export interface WriteupSaveCallbacks {
  isCurrent: () => boolean;
  onStatusChange: (status: WriteupOpStatus) => void;
  onErrorChange: (error: string | null) => void;
  onSaved: (saved: WriteupItem, baseline: PersistedWriteupBaseline) => void;
}

export interface WriteupExportCallbacks extends WriteupSaveCallbacks {
  onExported: (report: ReportExportResponse) => void;
  onDownload: (filename: string, markdown: string) => void;
  onResetIncludeFlag?: () => void;
}

export type WriteupFlowOutcome =
  | { status: "busy" }
  | { status: "stale" }
  | { status: "save_failed"; error: string }
  | { status: "export_failed"; error: string; savedBeforeFailure: boolean }
  | { status: "completed"; savedFirst: boolean };

export async function executeWriteupSaveFlow(params: {
  challengeId: string;
  challengeTitle: string;
  draft: WriteupDraftFields;
  guard: WriteupOperationGuard;
  deps: Pick<WriteupFlowApiDeps, "upsertWriteup" | "extractErrorMessage">;
  callbacks: WriteupSaveCallbacks;
}): Promise<WriteupFlowOutcome> {
  const { challengeId, challengeTitle, draft, guard, deps, callbacks } = params;
  const token = guard.tryAcquire();
  if (token === null) {
    return { status: "busy" };
  }

  const stillValid = () => callbacks.isCurrent() && guard.ownsToken(token);
  callbacks.onErrorChange(null);
  callbacks.onStatusChange("saving");

  try {
    const saved = await deps.upsertWriteup(challengeId, {
      title: resolveEffectiveWriteupTitle(draft.title, challengeTitle),
      content_markdown: draft.contentMarkdown,
      lessons_learned: draft.lessonsLearned,
      include_flag_explicit: false,
    });
    if (!stillValid()) {
      return { status: "stale" };
    }
    callbacks.onSaved(saved, buildWriteupBaselineFromSaved(saved));
    return { status: "completed", savedFirst: true };
  } catch (err) {
    if (!stillValid()) {
      return { status: "stale" };
    }
    const msg = deps.extractErrorMessage(err, "Failed to save writeup");
    const actionable = `Failed to save writeup: ${msg}. Your local unsaved text is preserved.`;
    callbacks.onErrorChange(actionable);
    return { status: "save_failed", error: actionable };
  } finally {
    if (guard.ownsToken(token)) {
      guard.release(token);
      if (callbacks.isCurrent()) {
        callbacks.onStatusChange("idle");
      }
    }
  }
}

export async function executeWriteupExportFlow(params: {
  challengeId: string;
  challengeTitle: string;
  draft: WriteupDraftFields;
  baseline: PersistedWriteupBaseline | null;
  guard: WriteupOperationGuard;
  deps: WriteupFlowApiDeps;
  callbacks: WriteupExportCallbacks;
}): Promise<WriteupFlowOutcome> {
  const { challengeId, challengeTitle, draft, baseline, guard, deps, callbacks } = params;
  const token = guard.tryAcquire();
  if (token === null) {
    return { status: "busy" };
  }

  const stillValid = () => callbacks.isCurrent() && guard.ownsToken(token);
  const dirty = isWriteupDraftDirty(draft, baseline, challengeTitle);
  let savedFirst = false;

  callbacks.onErrorChange(null);

  try {
    if (dirty) {
      callbacks.onStatusChange("saving");
      let saved: WriteupItem;
      try {
        saved = await deps.upsertWriteup(challengeId, {
          title: resolveEffectiveWriteupTitle(draft.title, challengeTitle),
          content_markdown: draft.contentMarkdown,
          lessons_learned: draft.lessonsLearned,
          include_flag_explicit: false,
        });
      } catch (err) {
        if (!stillValid()) {
          return { status: "stale" };
        }
        const msg = deps.extractErrorMessage(err, "Failed to save writeup");
        const actionable = `Could not save writeup before export: ${msg}. Export cancelled to avoid stale report output; your unsaved edits are preserved.`;
        callbacks.onErrorChange(actionable);
        return { status: "save_failed", error: actionable };
      }

      if (!stillValid()) {
        return { status: "stale" };
      }
      savedFirst = true;
      callbacks.onSaved(saved, buildWriteupBaselineFromSaved(saved));
    }

    callbacks.onStatusChange("exporting");
    let report: ReportExportResponse;
    try {
      report = await deps.exportChallengeReport(challengeId, {
        include_flag: Boolean(draft.includeFlag),
        lessons_learned: draft.lessonsLearned,
      });
    } catch (err) {
      if (!stillValid()) {
        return { status: "stale" };
      }
      const msg = deps.extractErrorMessage(err, "Failed to export Markdown report");
      const actionable = savedFirst
        ? `Writeup changes were saved, but Markdown export failed: ${msg}.`
        : `Markdown export failed: ${msg}.`;
      callbacks.onErrorChange(actionable);
      return { status: "export_failed", error: actionable, savedBeforeFailure: savedFirst };
    }

    if (!stillValid()) {
      return { status: "stale" };
    }
    callbacks.onExported(report);
    callbacks.onDownload(report.filename, report.markdown);
    return { status: "completed", savedFirst };
  } finally {
    if (guard.ownsToken(token)) {
      guard.release(token);
      if (callbacks.isCurrent()) {
        callbacks.onResetIncludeFlag?.();
        callbacks.onStatusChange("idle");
      }
    }
  }
}
