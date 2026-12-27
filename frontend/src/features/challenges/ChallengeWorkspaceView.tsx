import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { AssistantPanel } from "../assistant/AssistantPanel";
import { InvestigationGraphPanel } from "../kb/InvestigationGraphPanel";
import { SafeScriptsPanel } from "../kb/SafeScriptsPanel";
import {
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  Flag,
  FolderOpen,
  KeyRound,
  Lightbulb,
  Lock,
  Microscope,
  Pencil,
  Pin,
  Play,
  RotateCw,
  ShieldAlert,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type {
  AnalysisRun,
  Challenge,
  ChallengeFile,
  ChallengeHint,
  FindingItem,
  HexPage,
  JobItem,
  MaskedFlag,
  NoteItem,
  ReportExportResponse,
  TimelineEvent,
  ToolStatus,
} from "../../types/api";
import { OutputDock } from "../../components/OutputDock";
import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";
import {
  JobPollingCoordinator,
  isJobNonTerminal,
  mergeJobIntoList,
} from "../jobs/jobPollingState";
import { executeSingleFlightJobAction } from "../jobs/jobsHistoryState";
import { ToolParametersForm } from "../jobs/ToolParametersForm";
import { describeToolState } from "../jobs/toolsRegistryState";
import {
  createInitialToolParamsDraftMap,
  resetSingleToolParamsDraft,
  validateAndBuildToolParams,
  type AllowlistedToolId,
  type ToolParamFieldErrors,
  type ToolParamsDraftMap,
} from "../jobs/toolParamsState";
import { sanitizeJobErrorMessage } from "../../components/outputDockState";
import { AnalysisPanel } from "./AnalysisPanel";
import { Badge, Button, EmptyState, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import {
  WORKSPACE_HEX_DEFAULT_LIMIT,
  WORKSPACE_HEX_WINDOW_SIZES,
  WorkspaceAsyncTracker,
  clampHexOffsetToBounds,
  clampHexWindowLimit,
  computeHexPaginationState,
  createResetWorkspaceStateSnapshot,
  formatHexOffset,
  padAsciiColumn,
  padHexBytesColumn,
  parseHexJumpOffset,
  unwrapScopedArtifactData,
  unwrapScopedChallengeData,
  type ScopedChallengeData,
  type ScopedWorkspaceArtifactData,
} from "./workspaceHexState";
import {
  WriteupOperationGuard,
  buildWriteupBaselineFromApi,
  createInitialIncludeFlagOptIn,
  executeWriteupExportFlow,
  executeWriteupSaveFlow,
  isWriteupDraftDirty,
  type PersistedWriteupBaseline,
  type WriteupOpStatus,
} from "./workspaceWriteupState";
import {
  CHALLENGE_CATEGORIES,
  CHALLENGE_DIFFICULTIES,
  SingleFlightOperationGuard,
  buildChallengeDraftFromModel,
  buildHintDraftFromModel,
  createEmptyChallengeDraft,
  createEmptyHintDraft,
  executeChallengeEditSave,
  executeChallengeStatusTransition,
  executeHintEditSave,
  executeHintUnlock,
  mergeHintIntoList,
  parseNormalizedTags,
  validateHintFormDraft,
  type ChallengeFieldErrors,
  type ChallengeFormDraft,
  type HintFormDraft,
} from "./challengeManagementState";
import {
  buildArtifactListPresentation,
  computeFileDeleteImpact,
  deriveArchivedArtifactControls,
  executeScopedArtifactDownload,
  executeScopedChallengeFileDelete,
  resolveSelectionAfterFileDelete,
  type ArtifactListFilterKind,
} from "./artifactLifecycleState";
import {
  FINDING_CONFIDENCES,
  FINDING_SEVERITIES,
  buildFindingDraftFromModel,
  buildNoteDraftFromModel,
  buildSelectableFindingJobs,
  clearRevealedFlagsState,
  createEmptyFindingDraft,
  createEmptyManualFlagDraft,
  createEmptyNoteDraft,
  deriveFindingDisplayMetadata,
  deriveFlagCardPresentation,
  detachDeletedFileFromFindingDraft,
  executeScopedFindingMutation,
  hideRevealedFlagValue,
  mergeFindingIntoList,
  mergeNoteIntoList,
  setRevealedFlagValue,
  shouldOfferRevertSolvedChallenge,
  syncPristineFindingDraftCategory,
  validateFindingFormDraft,
  validateManualFlagDraft,
  validateNoteFormDraft,
  type FindingFormDraft,
  type FlagLifecycleStatus,
  type ManualFlagDraft,
  type NoteFormDraft,
} from "./evidenceLifecycleState";

type WorkspaceTab =
  | "overview"
  | "analysis"
  | "hex"
  | "jobs"
  | "findings"
  | "writeup"
  | "graph"
  | "scripts"
  | "timeline";

function triggerMarkdownFileDownload(filename: string, markdown: string): void {
  if (typeof document === "undefined" || typeof URL.createObjectURL !== "function") {
    return;
  }
  const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function ChallengeWorkspaceView({
  actorId,
  challengeId,
  initialTab = "overview",
  onBack,
  onOpenCryptoLab,
  onOpenForensicsLab,
}: {
  actorId: string;
  challengeId: string;
  initialTab?: WorkspaceTab;
  onBack: () => void;
  onOpenCryptoLab?: (challengeId: string, fileId: string | null) => void;
  onOpenForensicsLab?: (challengeId: string, fileId: string | null) => void;
}) {
  const trackerRef = useRef<WorkspaceAsyncTracker>(new WorkspaceAsyncTracker());
  const writeupGuardRef = useRef<WriteupOperationGuard>(new WriteupOperationGuard());
  const editGuardRef = useRef<SingleFlightOperationGuard>(new SingleFlightOperationGuard());
  const jobPollerRef = useRef<JobPollingCoordinator | null>(null);
  const activeChallengeIdRef = useRef<string>(challengeId);
  const selectedFileIdRef = useRef<string | null>(null);
  const activeJobIdRef = useRef<string | null>(null);
  const writeupHydratedChallengeRef = useRef<string | null>(null);

  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [files, setFiles] = useState<ChallengeFile[]>([]);
  const [hints, setHints] = useState<ChallengeHint[]>([]);
  const [flags, setFlags] = useState<MaskedFlag[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [activeJob, setActiveJob] = useState<JobItem | null>(null);
  const [jobPollError, setJobPollError] = useState<string | null>(null);
  const [toolId, setToolId] = useState<AllowlistedToolId>("file");
  const [toolParamsDrafts, setToolParamsDrafts] = useState<ToolParamsDraftMap>(() =>
    createInitialToolParamsDraftMap(),
  );
  const [toolParamFieldErrors, setToolParamFieldErrors] = useState<ToolParamFieldErrors>({});
  const [toolLaunchError, setToolLaunchError] = useState<string | null>(null);
  const [runningJob, setRunningJob] = useState(false);
  const [toolsRegistry, setToolsRegistry] = useState<ToolStatus[]>([]);
  const [revealedMap, setRevealedMap] = useState<Record<string, ScopedChallengeData<string>>>({});

  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [hexOffset, setHexOffset] = useState<number>(0);
  const [hexLimit, setHexLimit] = useState<number>(WORKSPACE_HEX_DEFAULT_LIMIT);
  const [hexJumpInput, setHexJumpInput] = useState<string>(formatHexOffset(0));
  const [hexState, setHexState] = useState<ScopedWorkspaceArtifactData<HexPage> | null>(null);
  const [hexLoading, setHexLoading] = useState<boolean>(false);
  const [hexError, setHexError] = useState<string | null>(null);
  const [hexBoundaryNotice, setHexBoundaryNotice] = useState<string | null>(null);

  const [analysisState, setAnalysisState] =
    useState<ScopedWorkspaceArtifactData<AnalysisRun> | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [fileFilterQuery, setFileFilterQuery] = useState("");
  const [fileFilterKind, setFileFilterKind] = useState<ArtifactListFilterKind>("all");
  const [tab, setTab] = useState<WorkspaceTab>(initialTab);
  const [busyJobActionKey, setBusyJobActionKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [busyArtifactActionKey, setBusyArtifactActionKey] = useState<string | null>(null);
  const [confirmDeleteFileId, setConfirmDeleteFileId] = useState<string | null>(null);
  const [fileActionError, setFileActionError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [editOpen, setEditOpen] = useState(false);
  const [editDraft, setEditDraft] = useState<ChallengeFormDraft>(() =>
    createEmptyChallengeDraft(),
  );
  const [editFieldErrors, setEditFieldErrors] = useState<ChallengeFieldErrors>({});
  const [editError, setEditError] = useState<string | null>(null);
  const [editSuccessNotice, setEditSuccessNotice] = useState<string | null>(null);
  const [editSaving, setEditSaving] = useState(false);
  const [statusUpdating, setStatusUpdating] = useState(false);

  const [flagDraft, setFlagDraft] = useState<ManualFlagDraft>(() =>
    createEmptyManualFlagDraft(),
  );
  const [flagFormError, setFlagFormError] = useState<string | null>(null);
  const [flagActionNotice, setFlagActionNotice] = useState<string | null>(null);
  const [offerRevertSolvedPrompt, setOfferRevertSolvedPrompt] = useState(false);
  const [hintDraft, setHintDraft] = useState<HintFormDraft>(() => createEmptyHintDraft());
  const [hintFormError, setHintFormError] = useState<string | null>(null);
  const [addingHint, setAddingHint] = useState(false);
  const [editingHintId, setEditingHintId] = useState<string | null>(null);
  const [editingHintDraft, setEditingHintDraft] = useState<HintFormDraft>(() =>
    createEmptyHintDraft(),
  );
  const [editingHintError, setEditingHintError] = useState<string | null>(null);
  const [busyHintKey, setBusyHintKey] = useState<string | null>(null);

  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [notes, setNotes] = useState<NoteItem[]>([]);
  const [findingDraft, setFindingDraft] = useState<FindingFormDraft>(() =>
    createEmptyFindingDraft(),
  );
  const [showCreateEvidenceJson, setShowCreateEvidenceJson] = useState(false);
  const [findingFormError, setFindingFormError] = useState<string | null>(null);
  const [findingSuccessNotice, setFindingSuccessNotice] = useState<string | null>(null);
  const [editingFindingId, setEditingFindingId] = useState<string | null>(null);
  const [editingFindingDraft, setEditingFindingDraft] = useState<FindingFormDraft>(() =>
    createEmptyFindingDraft(),
  );
  const [editingFindingError, setEditingFindingError] = useState<string | null>(null);
  const [confirmDeleteFindingId, setConfirmDeleteFindingId] = useState<string | null>(null);
  const [expandedEvidenceIds, setExpandedEvidenceIds] = useState<Record<string, boolean>>({});
  const [busyEvidenceKey, setBusyEvidenceKey] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState<NoteFormDraft>(() => createEmptyNoteDraft());
  const [noteFormError, setNoteFormError] = useState<string | null>(null);
  const [noteSuccessNotice, setNoteSuccessNotice] = useState<string | null>(null);
  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const [editingNoteDraft, setEditingNoteDraft] = useState<NoteFormDraft>(() =>
    createEmptyNoteDraft(),
  );
  const [editingNoteError, setEditingNoteError] = useState<string | null>(null);
  const [confirmDeleteNoteId, setConfirmDeleteNoteId] = useState<string | null>(null);

  const [writeupTitle, setWriteupTitle] = useState("");
  const [writeupBody, setWriteupBody] = useState("");
  const [lessonsLearned, setLessonsLearned] = useState("");
  const [includeFlagExport, setIncludeFlagExport] = useState(false);
  const [persistedWriteupState, setPersistedWriteupState] =
    useState<ScopedChallengeData<PersistedWriteupBaseline> | null>(null);
  const [writeupOpStatus, setWriteupOpStatus] = useState<WriteupOpStatus>("idle");
  const [writeupError, setWriteupError] = useState<string | null>(null);
  const [exportedReportState, setExportedReportState] =
    useState<ScopedChallengeData<ReportExportResponse> | null>(null);

  const applyChallengeResetSnapshot = useCallback(() => {
    const snap = createResetWorkspaceStateSnapshot();
    selectedFileIdRef.current = snap.selectedFileId;
    activeJobIdRef.current = null;
    writeupHydratedChallengeRef.current = null;
    writeupGuardRef.current.resetForChallengeSwitch();
    editGuardRef.current.reset();
    setJobPollError(null);
    setEditOpen(false);
    setEditDraft(createEmptyChallengeDraft());
    setEditFieldErrors({});
    setEditError(null);
    setEditSuccessNotice(null);
    setEditSaving(false);
    setStatusUpdating(false);

    setChallenge(snap.challenge);
    setFiles(snap.files);
    setHints(snap.hints);
    setFlags(snap.flags);
    setTimeline(snap.timeline);
    setJobs(snap.jobs);
    setFindings(snap.findings);
    setNotes(snap.notes);
    setSelectedFileId(snap.selectedFileId);
    setHexOffset(snap.hexOffset);
    setHexJumpInput(snap.hexJumpInput);
    setHexState(snap.hexState);
    setHexLoading(snap.hexLoading);
    setHexError(snap.hexError);
    setHexBoundaryNotice(snap.hexBoundaryNotice);
    setAnalysisState(snap.analysisState);
    setAnalysisLoading(snap.analysisLoading);
    setAnalysisError(null);
    setFileFilterQuery("");
    setFileFilterKind("all");
    setActiveJob(snap.activeJob);
    setRunningJob(snap.runningJob);
    setToolLaunchError(snap.toolLaunchError);
    setToolParamFieldErrors(snap.toolParamFieldErrors);
    setBusyJobActionKey(null);
    setRevealedMap(snap.revealedMap);
    setExportedReportState(snap.exportedReportState);
    setPersistedWriteupState(snap.persistedWriteupState);
    setWriteupOpStatus(snap.writeupOpStatus);
    setWriteupError(snap.writeupError);
    setIncludeFlagExport(snap.includeFlagExport);
    setWriteupTitle(snap.writeupTitle);
    setWriteupBody(snap.writeupBody);
    setLessonsLearned(snap.lessonsLearned);
    setFlagDraft(createEmptyManualFlagDraft());
    setFlagFormError(null);
    setFlagActionNotice(null);
    setOfferRevertSolvedPrompt(false);
    setHintDraft(createEmptyHintDraft());
    setHintFormError(null);
    setAddingHint(false);
    setEditingHintId(null);
    setEditingHintDraft(createEmptyHintDraft());
    setEditingHintError(null);
    setBusyHintKey(null);
    setFindingDraft(
      createEmptyFindingDraft(snap.challenge?.category ?? "forensics", null),
    );
    setShowCreateEvidenceJson(false);
    setFindingFormError(null);
    setFindingSuccessNotice(null);
    setEditingFindingId(null);
    setEditingFindingDraft(createEmptyFindingDraft());
    setEditingFindingError(null);
    setConfirmDeleteFindingId(null);
    setExpandedEvidenceIds({});
    setBusyEvidenceKey(null);
    setNoteDraft(createEmptyNoteDraft());
    setNoteFormError(null);
    setNoteSuccessNotice(null);
    setEditingNoteId(null);
    setEditingNoteDraft(createEmptyNoteDraft());
    setEditingNoteError(null);
    setConfirmDeleteNoteId(null);
    setUploading(snap.uploading);
    setBusyArtifactActionKey(null);
    setConfirmDeleteFileId(null);
    setFileActionError(null);
    setError(snap.error);
    setLoading(snap.loading);
  }, []);

  const refreshArtifactsAfterJob = useCallback(async (targetChallengeId: string) => {
    const op = trackerRef.current.beginChallengeOp(targetChallengeId);
    try {
      const [flg, tml] = await Promise.all([
        api.listFlags(targetChallengeId),
        api.listTimeline(targetChallengeId),
      ]);
      if (!op.isCurrent()) {
        return;
      }
      setFlags(flg.items);
      setTimeline(tml.items);
    } catch {
      // Non-fatal auxiliary refresh; primary job state is already updated
    }
  }, []);

  if (jobPollerRef.current === null) {
    jobPollerRef.current = new JobPollingCoordinator({
      fetchJob: (jobId) => api.getJob(jobId),
      extractErrorInfo: (err) =>
        err instanceof ApiClientError
          ? { message: err.message, status: err.status }
          : {
              message: err instanceof Error ? err.message : "Failed to poll job status",
              status: null,
            },
      onJobUpdate: (updatedJob, transitionedToTerminal) => {
        const activeCid = activeChallengeIdRef.current;
        if (!activeCid || updatedJob.challenge_id !== activeCid) {
          return;
        }
        setJobPollError(null);
        setJobs((prev) => mergeJobIntoList(prev, updatedJob, activeCid));
        setActiveJob((prev) => {
          if (activeJobIdRef.current === updatedJob.id || prev?.id === updatedJob.id) {
            return updatedJob;
          }
          return prev;
        });
        if (transitionedToTerminal) {
          void refreshArtifactsAfterJob(activeCid);
        }
      },
      onPollError: (_jobId, message) => {
        setJobPollError(message);
      },
      onPollTimeout: (_jobId, message) => {
        setJobPollError(message);
      },
    });
  }

  useEffect(() => {
    trackerRef.current.mount();
    jobPollerRef.current?.mount();
    return () => {
      jobPollerRef.current?.dispose();
      writeupGuardRef.current.resetForChallengeSwitch();
      editGuardRef.current.reset();
      setRevealedMap(clearRevealedFlagsState());
      setHints([]);
      setIncludeFlagExport(createInitialIncludeFlagOptIn());
      trackerRef.current.unmount();
    };
  }, []);

  const selectArtifactInChallenge = useCallback((nextFileId: string | null) => {
    if (selectedFileIdRef.current === nextFileId) {
      trackerRef.current.selectFile(nextFileId);
      return;
    }
    selectedFileIdRef.current = nextFileId;
    trackerRef.current.selectFile(nextFileId);
    setSelectedFileId(nextFileId);
    setHexOffset(0);
    setHexJumpInput(formatHexOffset(0));
    setHexState(null);
    setHexLoading(false);
    setHexError(null);
    setHexBoundaryNotice(null);
    setAnalysisState(null);
    setAnalysisLoading(false);
    setAnalysisError(null);
  }, []);

  const refreshAll = useCallback(
    async (
      targetChallengeId: string = challengeId,
      options?: { preserveNullSelection?: boolean },
    ) => {
      const op = trackerRef.current.beginChallengeOp(targetChallengeId);
      try {
        const [ch, fl, hnt, flg, tml, jbs, fnd, nts, wu, tls] = await Promise.all([
          api.getChallenge(targetChallengeId),
          api.listFiles(targetChallengeId),
          api.listHints(targetChallengeId),
          api.listFlags(targetChallengeId),
          api.listTimeline(targetChallengeId),
          api.listChallengeJobs(targetChallengeId),
          api.listFindings(targetChallengeId),
          api.listNotes(targetChallengeId),
          api.getWriteup(targetChallengeId),
          api.listTools().catch(() => null),
        ]);
        if (!op.isCurrent()) {
          return;
        }
        if (tls?.items) {
          setToolsRegistry(tls.items);
        }

        setChallenge(ch);
        if (ch.status !== "solved") {
          setOfferRevertSolvedPrompt(false);
        }
        setFindingDraft((prev) => syncPristineFindingDraftCategory(prev, ch.category));
        setFiles(fl.items);
        setHints(hnt.items);
        setFlags(flg.items);
        setTimeline(tml.items);
        setJobs(jbs.items);
        setFindings(fnd.items);
        setNotes(nts.items);
        jobPollerRef.current?.syncJobs(jbs.items);

        const latestBaseline = buildWriteupBaselineFromApi(
          wu.writeup,
          wu.default_title,
          ch.title,
        );
        setPersistedWriteupState({
          challengeId: targetChallengeId,
          data: latestBaseline,
        });

        if (writeupHydratedChallengeRef.current !== targetChallengeId) {
          setWriteupTitle(latestBaseline.title);
          setWriteupBody(latestBaseline.contentMarkdown);
          setLessonsLearned(latestBaseline.lessonsLearned);
          setIncludeFlagExport(createInitialIncludeFlagOptIn());
          writeupHydratedChallengeRef.current = targetChallengeId;
        }

        const currentActiveJobId = activeJobIdRef.current;
        if (!currentActiveJobId) {
          const firstJob = jbs.items[0] ?? null;
          activeJobIdRef.current = firstJob?.id ?? null;
          setActiveJob(firstJob);
        } else {
          const updated = jbs.items.find((j) => j.id === currentActiveJobId) ?? null;
          if (updated) {
            setActiveJob(updated);
          }
        }

        const currentSelectedFid = selectedFileIdRef.current;
        if (!currentSelectedFid) {
          if (!options?.preserveNullSelection) {
            const firstFid = fl.items[0]?.id ?? null;
            selectArtifactInChallenge(firstFid);
          }
        } else if (!fl.items.some((f) => f.id === currentSelectedFid)) {
          selectArtifactInChallenge(
            options?.preserveNullSelection ? null : (fl.items[0]?.id ?? null),
          );
        }

        setError(null);
      } catch (err) {
        if (!op.isCurrent()) {
          return;
        }
        setError(err instanceof ApiClientError ? err.message : "Failed to load challenge");
      } finally {
        if (op.isCurrent()) {
          setLoading(false);
        }
      }
    },
    [challengeId, selectArtifactInChallenge],
  );

  useEffect(() => {
    activeChallengeIdRef.current = challengeId;
    trackerRef.current.mount();
    jobPollerRef.current?.mount();
    jobPollerRef.current?.setScope(`challenge:${challengeId}`, challengeId);
    const switchedChallenge = trackerRef.current.setActiveChallenge(challengeId);
    if (switchedChallenge) {
      applyChallengeResetSnapshot();
    } else {
      setLoading(true);
    }
    void refreshAll(challengeId);
  }, [challengeId, refreshAll, applyChallengeResetSnapshot]);

  useEffect(() => {
    setTab(initialTab);
  }, [challengeId, initialTab]);

  const fetchHexSlice = useCallback(
    async (targetChallengeId: string, targetFileId: string, offset: number, limit: number) => {
      const req = trackerRef.current.beginHexRequest(targetChallengeId, targetFileId);
      setHexLoading(true);
      setHexError(null);
      try {
        const page = await api.getFileHex(targetChallengeId, targetFileId, offset, limit);
        if (!req.isCurrent()) {
          return;
        }
        setHexState({
          challengeId: targetChallengeId,
          fileId: targetFileId,
          data: page,
        });
      } catch (err) {
        if (!req.isCurrent()) {
          return;
        }
        setHexError(err instanceof ApiClientError ? err.message : "Failed to load hex slice");
      } finally {
        if (req.isCurrent()) {
          setHexLoading(false);
        }
      }
    },
    [],
  );

  const isCurrentChallengeLoaded = challenge !== null && challenge.id === challengeId;
  const activeHexPage = unwrapScopedArtifactData(hexState, challengeId, selectedFileId);
  const activeAnalysisRun = unwrapScopedArtifactData(analysisState, challengeId, selectedFileId);
  const exportedReport = unwrapScopedChallengeData(exportedReportState, challengeId);
  const persistedWriteup = unwrapScopedChallengeData(persistedWriteupState, challengeId);

  useEffect(() => {
    if (!isCurrentChallengeLoaded || !selectedFileId || tab !== "hex") {
      return;
    }
    if (activeHexPage && activeHexPage.offset === hexOffset && activeHexPage.limit === hexLimit) {
      return;
    }
    void fetchHexSlice(challengeId, selectedFileId, hexOffset, hexLimit);
  }, [
    challengeId,
    isCurrentChallengeLoaded,
    selectedFileId,
    tab,
    hexOffset,
    hexLimit,
    activeHexPage,
    fetchHexSlice,
  ]);

  const loadAnalysis = useCallback(async () => {
    if (!selectedFileId) {
      setAnalysisState(null);
      setAnalysisError(null);
      return;
    }
    const req = trackerRef.current.beginAnalysisRequest(challengeId, selectedFileId);
    setAnalysisLoading(true);
    setAnalysisError(null);
    try {
      const res = await api.getFileAnalysis(challengeId, selectedFileId);
      if (!req.isCurrent()) {
        return;
      }
      setAnalysisState({
        challengeId,
        fileId: selectedFileId,
        data: res,
      });
    } catch (err) {
      if (req.isCurrent()) {
        setAnalysisState(null);
        if (err instanceof ApiClientError && err.status === 404) {
          setAnalysisError(null);
        } else {
          setAnalysisError(
            err instanceof ApiClientError ? err.message : "Failed to load file analysis",
          );
        }
      }
    } finally {
      if (req.isCurrent()) {
        setAnalysisLoading(false);
      }
    }
  }, [challengeId, selectedFileId]);

  useEffect(() => {
    if (isCurrentChallengeLoaded && tab === "analysis") {
      void loadAnalysis();
    }
  }, [isCurrentChallengeLoaded, tab, loadAnalysis]);

  async function handleDownloadChallengeFile(file: ChallengeFile) {
    if (file.challenge_id !== challengeId) return;
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    const lockKey = `dl:${targetCid}:${file.id}`;
    await executeScopedArtifactDownload({
      lockKey,
      fallbackFilename: file.original_filename,
      guard: editGuardRef.current,
      isCurrentScope: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      downloadApi: () =>
        api.downloadChallengeFile(targetCid, file.id, file.original_filename),
      onBusyKeyChange: setBusyArtifactActionKey,
      onErrorChange: setFileActionError,
    });
  }

  async function handleDeleteChallengeFile(file: ChallengeFile) {
    if (file.challenge_id !== challengeId) return;
    const controls = deriveArchivedArtifactControls(challenge?.status);
    if (!controls.canDelete) {
      setFileActionError(
        controls.notice ??
          "Cannot delete artifacts from an archived challenge; unarchive the challenge first.",
      );
      return;
    }
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeScopedChallengeFileDelete({
      challengeId: targetCid,
      fileId: file.id,
      guard: editGuardRef.current,
      isCurrentScope: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      deleteApi: api.deleteFile,
      onBusyKeyChange: setBusyArtifactActionKey,
      onErrorChange: setFileActionError,
      onDeleted: async () => {
        setConfirmDeleteFileId((prev) => (prev === file.id ? null : prev));
        setFindingDraft((prev) => detachDeletedFileFromFindingDraft(prev, file.id));
        setEditingFindingDraft((prev) => detachDeletedFileFromFindingDraft(prev, file.id));
        const nextSelection = resolveSelectionAfterFileDelete(
          selectedFileIdRef.current,
          file.id,
        );
        selectArtifactInChallenge(nextSelection);
        await refreshAll(targetCid, { preserveNullSelection: true });
      },
    });
  }

  async function handleUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const controls = deriveArchivedArtifactControls(challenge?.status);
    if (!controls.canUpload) {
      setFileActionError(
        controls.notice ??
          "Cannot upload artifacts to an archived challenge; unarchive the challenge first.",
      );
      e.target.value = "";
      return;
    }
    const op = trackerRef.current.beginChallengeOp(challengeId);
    setUploading(true);
    setError(null);
    try {
      const uploaded = await api.uploadFile(challengeId, file);
      if (!op.isCurrent()) return;
      selectArtifactInChallenge(uploaded.id);
      await refreshAll(challengeId);
    } catch (err) {
      if (op.isCurrent()) {
        setError(err instanceof ApiClientError ? err.message : "Upload failed");
      }
    } finally {
      if (op.isCurrent()) {
        setUploading(false);
      }
      e.target.value = "";
    }
  }

  function updateEditField<K extends keyof ChallengeFormDraft>(
    key: K,
    value: ChallengeFormDraft[K],
  ) {
    setEditDraft((prev) => ({ ...prev, [key]: value }));
    setEditError(null);
    setEditSuccessNotice(null);
    setEditFieldErrors((prev) => {
      if (Object.keys(prev).length === 0) return prev;
      const next = { ...prev };
      if (key === "eventName") delete next.event_name;
      else if (key === "flagFormatRegex") delete next.flag_format_regex;
      else if (key === "remoteInfo") delete next.remote_info;
      else if (key === "tagsInput") delete next.tags;
      else delete next[key as keyof ChallengeFieldErrors];
      return next;
    });
  }

  function handleOpenEditPanel() {
    if (!challenge || challenge.id !== challengeId) return;
    if (editOpen) {
      setEditOpen(false);
      setEditError(null);
      setEditFieldErrors({});
      return;
    }
    setEditDraft(buildChallengeDraftFromModel(challenge));
    setEditFieldErrors({});
    setEditError(null);
    setEditSuccessNotice(null);
    setEditOpen(true);
  }

  async function handleSaveChallengeEdit(e: FormEvent) {
    e.preventDefault();
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeChallengeEditSave({
      challengeId: targetCid,
      draft: editDraft,
      guard: editGuardRef.current,
      isCurrentChallenge: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      updateChallengeApi: api.updateChallenge,
      onSavingChange: setEditSaving,
      onErrorChange: (banner, fieldErrs) => {
        setEditError(banner);
        setEditFieldErrors(fieldErrs);
      },
      onSaved: (updated) => {
        setChallenge(updated);
        setEditDraft(buildChallengeDraftFromModel(updated));
        setEditOpen(false);
        setEditSuccessNotice("Challenge details saved.");
        void api
          .listTimeline(targetCid)
          .then((res) => {
            if (op.isCurrent()) {
              setTimeline(res.items);
            }
          })
          .catch(() => undefined);
      },
    });
  }

  async function handleStatusChange(nextStatus: string) {
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeChallengeStatusTransition({
      challengeId: targetCid,
      nextStatus,
      guard: editGuardRef.current,
      isCurrentChallenge: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      updateChallengeApi: api.updateChallenge,
      archiveChallengeApi: api.archiveChallenge,
      onBusyChange: setStatusUpdating,
      onErrorChange: setError,
      onSaved: async (updated) => {
        setChallenge(updated);
        if (updated.status !== "solved") {
          setOfferRevertSolvedPrompt(false);
        }
        if (updated.status === "archived") {
          setConfirmDeleteFileId(null);
          setFileActionError(null);
        }
        await refreshAll(targetCid);
      },
    });
  }

  async function handleAddFlag(e: FormEvent) {
    e.preventDefault();
    const targetCid = challengeId;
    const isArch = challenge?.status === "archived";
    const validated = validateManualFlagDraft(flagDraft, isArch);
    if (!validated.ok) {
      setFlagFormError(validated.error);
      setFlagActionNotice(null);
      return;
    }
    const op = trackerRef.current.beginChallengeOp(targetCid);
    setFlagActionNotice(null);
    await executeScopedFindingMutation({
      lockKey: `create-flag:${targetCid}`,
      guard: editGuardRef.current,
      isCurrentScope: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      mutateApi: () => api.createFlag(targetCid, validated.payload),
      fallbackError: "Failed to save flag",
      onBusyKeyChange: setBusyEvidenceKey,
      onErrorChange: setFlagFormError,
      onSuccess: async (saved) => {
        setFlagDraft(createEmptyManualFlagDraft());
        if (saved.status === "confirmed") {
          setOfferRevertSolvedPrompt(false);
        }
        setFlagActionNotice(
          saved.status === "confirmed"
            ? "Confirmed flag encrypted and saved."
            : "Flag candidate encrypted and saved.",
        );
        await refreshAll(targetCid, { preserveNullSelection: true });
      },
    });
  }

  async function handleTransitionFlagStatus(
    flagId: string,
    nextStatus: FlagLifecycleStatus,
  ) {
    const targetCid = challengeId;
    const prevFlagStatus = flags.find((item) => item.id === flagId)?.status ?? "";
    const markSolved = nextStatus === "confirmed" && challenge?.status !== "archived";
    const op = trackerRef.current.beginChallengeOp(targetCid);
    setFlagActionNotice(null);
    await executeScopedFindingMutation({
      lockKey: `flag-status:${targetCid}:${flagId}`,
      guard: editGuardRef.current,
      isCurrentScope: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      mutateApi: () => api.updateFlagStatus(targetCid, flagId, nextStatus, markSolved),
      fallbackError: `Failed to mark flag ${nextStatus}`,
      onBusyKeyChange: setBusyEvidenceKey,
      onErrorChange: setFlagFormError,
      onSuccess: async (updated) => {
        const shouldRevert = shouldOfferRevertSolvedChallenge({
          previousFlagStatus: prevFlagStatus,
          updatedFlag: updated,
          currentChallengeStatus: challenge?.status,
        });
        setOfferRevertSolvedPrompt(shouldRevert);
        setFlagActionNotice(
          shouldRevert
            ? `Flag marked ${updated.status}. No confirmed flags remain for this solved challenge.`
            : `Flag marked ${updated.status}.`,
        );
        await refreshAll(targetCid, { preserveNullSelection: true });
      },
    });
  }

  async function handleReveal(flagId: string) {
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeScopedFindingMutation({
      lockKey: `reveal-flag:${targetCid}:${flagId}`,
      guard: editGuardRef.current,
      isCurrentScope: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      mutateApi: () => api.revealFlag(targetCid, flagId),
      fallbackError: "Failed to reveal flag",
      onBusyKeyChange: setBusyEvidenceKey,
      onErrorChange: setFlagFormError,
      onSuccess: (res) => {
        setRevealedMap((prev) => setRevealedFlagValue(prev, targetCid, flagId, res.value));
      },
    });
  }

  function handleHideRevealedFlag(flagId: string) {
    setRevealedMap((prev) => hideRevealedFlagValue(prev, flagId));
  }

  async function handleAddHint(e: FormEvent) {
    e.preventDefault();
    const lock = editGuardRef.current.tryAcquire(`add-hint:${challengeId}`);
    if (!lock) return;

    const validated = validateHintFormDraft(hintDraft);
    if (!validated.ok) {
      lock.release();
      setHintFormError(validated.error);
      return;
    }

    const op = trackerRef.current.beginChallengeOp(challengeId);
    setAddingHint(true);
    setHintFormError(null);
    try {
      await api.addHint(challengeId, validated.payload);
      if (!op.isCurrent()) return;
      setHintDraft(createEmptyHintDraft());
      await refreshAll(challengeId);
    } catch (err) {
      if (op.isCurrent()) {
        setHintFormError(err instanceof ApiClientError ? err.message : "Failed to add hint");
      }
    } finally {
      if (lock.ownsLock()) {
        lock.release();
        if (op.isCurrent()) {
          setAddingHint(false);
        }
      }
    }
  }

  function handleStartEditHint(hint: ChallengeHint) {
    if (hint.challenge_id !== challengeId) return;
    setEditingHintId(hint.id);
    setEditingHintDraft(buildHintDraftFromModel(hint));
    setEditingHintError(null);
  }

  async function handleSaveEditedHint(e: FormEvent, hintId: string) {
    e.preventDefault();
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeHintEditSave({
      challengeId: targetCid,
      hintId,
      draft: editingHintDraft,
      guard: editGuardRef.current,
      isCurrentChallenge: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      updateHintApi: api.updateHint,
      onBusyKeyChange: setBusyHintKey,
      onErrorChange: setEditingHintError,
      onSaved: (updated) => {
        setHints((prev) => mergeHintIntoList(prev, updated, targetCid));
        setEditingHintId(null);
        setEditingHintError(null);
      },
    });
  }

  async function handleUnlockHint(hint: ChallengeHint) {
    if (hint.challenge_id !== challengeId) return;
    const targetCid = challengeId;
    const op = trackerRef.current.beginChallengeOp(targetCid);
    await executeHintUnlock({
      challengeId: targetCid,
      hintId: hint.id,
      guard: editGuardRef.current,
      isCurrentChallenge: () => op.isCurrent() && activeChallengeIdRef.current === targetCid,
      unlockHintApi: api.updateHint,
      onBusyKeyChange: setBusyHintKey,
      onErrorChange: setHintFormError,
      onUnlocked: (updated) => {
        setHints((prev) => mergeHintIntoList(prev, updated, targetCid));
      },
    });
  }

  function handleHexStepOffset(nextOffset: number, targetFile: ChallengeFile) {
    setHexBoundaryNotice(null);
    setHexError(null);
    setHexOffset(nextOffset);
    setHexJumpInput(formatHexOffset(nextOffset));
    if (nextOffset === hexOffset) {
      void fetchHexSlice(challengeId, targetFile.id, nextOffset, hexLimit);
    }
  }

  function handleHexLimitChange(rawLimit: number, totalSize: number) {
    const nextLimit = clampHexWindowLimit(rawLimit);
    const clamped = clampHexOffsetToBounds(hexOffset, totalSize);
    setHexLimit(nextLimit);
    setHexError(null);
    setHexBoundaryNotice(null);
    if (clamped.offset !== hexOffset) {
      setHexOffset(clamped.offset);
      setHexJumpInput(formatHexOffset(clamped.offset));
    }
  }

  function handleHexJumpSubmit(e: FormEvent, targetFile: ChallengeFile, totalSize: number) {
    e.preventDefault();
    const parsed = parseHexJumpOffset(hexJumpInput);
    if (!parsed.ok) {
      setHexError(parsed.error);
      return;
    }
    const clamped = clampHexOffsetToBounds(parsed.offset, totalSize);
    setHexError(null);
    if (clamped.clampedToFileEnd) {
      setHexBoundaryNotice(
        `Requested offset (${parsed.offset}) reaches or exceeds file size (${totalSize} B); clamped to ${formatHexOffset(clamped.offset)} (${clamped.offset}).`,
      );
    } else if (clamped.clampedToMaxOffset) {
      setHexBoundaryNotice(
        `Requested offset exceeded 50 MiB limit; clamped to ${formatHexOffset(clamped.offset)}.`,
      );
    } else {
      setHexBoundaryNotice(null);
    }
    setHexOffset(clamped.offset);
    setHexJumpInput(formatHexOffset(clamped.offset));
    if (
      activeHexPage &&
      activeHexPage.offset === clamped.offset &&
      activeHexPage.limit === hexLimit
    ) {
      void fetchHexSlice(challengeId, targetFile.id, clamped.offset, hexLimit);
    }
  }

  if (loading || !isCurrentChallengeLoaded) {
    return (
      <div className="space-y-4">
        {error ? (
          <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        ) : null}
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-72 w-full" />
      </div>
    );
  }

  const selectedFile = files.find((f) => f.id === selectedFileId) ?? null;
  const effectiveHexTotalSize = activeHexPage?.total_size ?? selectedFile?.size_bytes ?? 0;
  const hexPagination = computeHexPaginationState(
    activeHexPage?.offset ?? hexOffset,
    hexLimit,
    effectiveHexTotalSize,
    activeHexPage?.bytes_returned ?? 0,
  );
  const hexIsRedacted = Boolean(
    activeHexPage && (activeHexPage.redacted || activeHexPage.redacted_spans_count > 0),
  );
  const scopedActiveJob =
    activeJob && activeJob.challenge_id === challengeId ? activeJob : null;
  const artifactControls = deriveArchivedArtifactControls(challenge.status);

  return (
    <div className="min-w-0 space-y-5 wrap-anywhere">
      <div
        className="flex flex-wrap items-center justify-between gap-3 border-b pb-4"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-3">
          <Button variant="ghost" onClick={onBack} className="px-2.5 py-1.5 text-xs">
            <ArrowLeft className="h-4 w-4" />
            Challenges
          </Button>
          <div>
            <h1 className="mb-1 break-words text-xl font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
              {challenge.title}
            </h1>
            <div className="flex flex-wrap items-center gap-1.5 text-xs" style={{ color: "var(--ink-muted)" }}>
              <Badge tone="cyan">{challenge.category}</Badge>
              <Badge tone="neutral">{challenge.difficulty}</Badge>
              {challenge.points !== null ? (
                <Badge tone="neutral">{challenge.points} pts</Badge>
              ) : null}
              {challenge.event_name ? <span>{challenge.event_name}</span> : null}
              {challenge.tags.map((tg) => (
                <Badge key={tg} tone="violet">
                  #{tg}
                </Badge>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            onClick={handleOpenEditPanel}
          >
            <Pencil className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
            {editOpen ? "Close Editor" : "Edit Challenge"}
          </Button>
          {onOpenCryptoLab ? (
            <Button
              variant="secondary"
              onClick={() => onOpenCryptoLab(challengeId, selectedFileId)}
            >
              <KeyRound className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
              Open in Crypto Lab
            </Button>
          ) : null}
          {onOpenForensicsLab ? (
            <Button
              variant="secondary"
              onClick={() => onOpenForensicsLab(challengeId, selectedFileId)}
            >
              <Microscope className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
              Open in Forensics Lab
            </Button>
          ) : null}
          <select
            aria-label="Challenge status"
            value={challenge.status}
            disabled={statusUpdating}
            onChange={(e) => void handleStatusChange(e.target.value)}
            className="ui-input w-auto px-3 py-1.5 text-xs disabled:cursor-not-allowed disabled:opacity-60"
          >
            <option value="new">new</option>
            <option value="investigating">investigating</option>
            <option value="stuck">stuck</option>
            <option value="solved">solved</option>
            <option value="archived">archived</option>
          </select>
        </div>
      </div>

      {error ? (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      {editSuccessNotice ? (
        <div
          role="status"
          className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
        >
          {editSuccessNotice}
        </div>
      ) : null}

      {editOpen ? (
        <Panel className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <h2 className="text-sm font-semibold text-slate-200">Edit Challenge Metadata</h2>
            <span className="font-mono text-[11px] text-slate-500">ID: {challenge.id}</span>
          </div>
          {editError ? (
            <div
              role="alert"
              className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
            >
              {editError}
            </div>
          ) : null}
          <form onSubmit={handleSaveChallengeEdit} noValidate className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <div className="md:col-span-2">
                <label
                  htmlFor="edit-ch-title"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Title <span className="text-rose-400">*</span>
                </label>
                <Input
                  id="edit-ch-title"
                  value={editDraft.title}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("title", e.target.value)}
                  required
                />
                {editFieldErrors.title ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.title}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="edit-ch-category"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Category
                </label>
                <select
                  id="edit-ch-category"
                  aria-label="Edit category"
                  value={editDraft.category}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("category", e.target.value)}
                  className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100"
                >
                  {CHALLENGE_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
                {editFieldErrors.category ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.category}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="edit-ch-difficulty"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Difficulty
                </label>
                <select
                  id="edit-ch-difficulty"
                  aria-label="Edit difficulty"
                  value={editDraft.difficulty}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("difficulty", e.target.value)}
                  className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100"
                >
                  {CHALLENGE_DIFFICULTIES.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
                {editFieldErrors.difficulty ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.difficulty}</p>
                ) : null}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div>
                <label
                  htmlFor="edit-ch-event"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Event Name
                </label>
                <Input
                  id="edit-ch-event"
                  placeholder="Clear to remove event name"
                  value={editDraft.eventName}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("eventName", e.target.value)}
                />
                {editFieldErrors.event_name ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.event_name}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="edit-ch-points"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Points
                </label>
                <Input
                  id="edit-ch-points"
                  placeholder="Optional (0 - 100000)"
                  inputMode="numeric"
                  value={editDraft.points}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("points", e.target.value)}
                />
                {editFieldErrors.points ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.points}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="edit-ch-tags"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Tags (comma-separated)
                </label>
                <Input
                  id="edit-ch-tags"
                  placeholder="e.g. rsa, wiener, forensics"
                  value={editDraft.tagsInput}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("tagsInput", e.target.value)}
                />
                {editFieldErrors.tags ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.tags}</p>
                ) : parseNormalizedTags(editDraft.tagsInput).tags.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {parseNormalizedTags(editDraft.tagsInput).tags.map((t) => (
                      <Badge key={t} tone="cyan">
                        #{t}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label
                  htmlFor="edit-ch-flag-regex"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Custom Flag Format Regex
                </label>
                <Input
                  id="edit-ch-flag-regex"
                  placeholder="Leave blank to use default CTF{...}/FLAG{...} patterns"
                  value={editDraft.flagFormatRegex}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("flagFormatRegex", e.target.value)}
                  className="font-mono text-xs"
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Pattern must match the challenge&apos;s actual flag format; validated server-side.
                  Clear this field to revert to default flag patterns.
                </p>
                {editFieldErrors.flag_format_regex ? (
                  <p className="mt-1 text-[11px] text-rose-300">
                    {editFieldErrors.flag_format_regex}
                  </p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="edit-ch-remote"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Remote Target / Connection Info
                </label>
                <Input
                  id="edit-ch-remote"
                  placeholder="Inert reference text, e.g. nc challenge.local 1337"
                  value={editDraft.remoteInfo}
                  disabled={editSaving}
                  onChange={(e) => updateEditField("remoteInfo", e.target.value)}
                  className="font-mono text-xs"
                />
                {editFieldErrors.remote_info ? (
                  <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.remote_info}</p>
                ) : null}
              </div>
            </div>

            <div>
              <label
                htmlFor="edit-ch-description"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                Description
              </label>
              <textarea
                id="edit-ch-description"
                rows={4}
                value={editDraft.description}
                disabled={editSaving}
                onChange={(e) => updateEditField("description", e.target.value)}
                className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100 focus:border-cyan-400/70 focus:outline-none"
              />
              {editFieldErrors.description ? (
                <p className="mt-1 text-[11px] text-rose-300">{editFieldErrors.description}</p>
              ) : null}
            </div>

            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                disabled={editSaving}
                onClick={() => {
                  setEditDraft(buildChallengeDraftFromModel(challenge));
                  setEditError(null);
                  setEditFieldErrors({});
                }}
              >
                Reset
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={editSaving}
                onClick={() => {
                  setEditOpen(false);
                  setEditError(null);
                  setEditFieldErrors({});
                }}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={editSaving}>
                {editSaving ? "Saving..." : "Save Changes"}
              </Button>
            </div>
          </form>
        </Panel>
      ) : null}

      <div className="ctf-ws-split grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(15rem,0.32fr)_minmax(0,1fr)]">
        {/* Left: Artifact Explorer */}
        <Panel className="min-w-0 p-3.5 sm:p-4">
          <div className="mb-3 flex items-center justify-between gap-2 border-b pb-2.5" style={{ borderColor: "var(--border-subtle)" }}>
            <h2 className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--ink-secondary)" }}>
              <FolderOpen className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
              Artifacts ({files.length})
            </h2>
            <label
              title={artifactControls.notice ?? undefined}
              className={`ui-btn ui-btn-secondary px-2.5 py-1 text-xs ${
                uploading || !artifactControls.canUpload
                  ? "cursor-not-allowed opacity-50"
                  : "cursor-pointer"
              }`}
            >
              <Upload className="h-3.5 w-3.5" />
              {uploading ? "Uploading..." : "Upload"}
              <input
                type="file"
                onChange={handleUpload}
                className="hidden"
                disabled={uploading || !artifactControls.canUpload}
              />
            </label>
          </div>

          {artifactControls.notice ? (
            <div
              role="status"
              className="mb-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200"
            >
              {artifactControls.notice}
            </div>
          ) : null}

          {fileActionError ? (
            <div
              role="alert"
              className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-2 text-xs text-rose-300"
            >
              {fileActionError}
            </div>
          ) : null}

          {files.length === 0 ? (
            <EmptyState
              icon={<FileCode2 className="h-5 w-5" />}
              title="No files uploaded"
              description="Files are hashed (MD5/SHA1/SHA256) and stored content-addressed outside the web root."
            />
          ) : (
            (() => {
              const listPres = buildArtifactListPresentation(
                files,
                fileFilterQuery,
                fileFilterKind,
              );
              const showFilterControls =
                files.length > 3 || listPres.extractedCount > 0 || fileFilterQuery.length > 0;
              return (
                <div className="space-y-2.5">
                  {showFilterControls ? (
                    <div className="space-y-1.5 rounded-md border border-slate-800/80 bg-[#06090E] p-2">
                      <Input
                        value={fileFilterQuery}
                        onChange={(e) => setFileFilterQuery(e.target.value)}
                        placeholder="Filter by filename, parent, MIME, SHA..."
                        className="py-1 text-xs"
                      />
                      <div className="flex flex-wrap items-center gap-1 text-[10px]">
                        {(
                          [
                            ["all", `All (${listPres.totalCount})`],
                            ["roots", `Uploaded (${listPres.rootCount})`],
                            ["extracted", `Extracted (${listPres.extractedCount})`],
                          ] as const
                        ).map(([kindKey, label]) => (
                          <button
                            key={kindKey}
                            type="button"
                            onClick={() => setFileFilterKind(kindKey)}
                            className={`rounded px-2 py-0.5 font-medium ${
                              fileFilterKind === kindKey
                                ? "bg-[#172130] text-cyan-300"
                                : "text-slate-400 hover:text-slate-200"
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    </div>
                  ) : null}

                  <div className="max-h-72 space-y-1.5 overflow-y-auto pr-0.5 xl:max-h-[34rem]">
                    {listPres.items.length === 0 ? (
                      <div className="rounded border border-slate-800 bg-[#06090E] px-3 py-4 text-center text-xs text-slate-500">
                        No challenge files match the active filter.
                      </div>
                    ) : null}
                    {listPres.items.map(({ file: f, parentFilename, childCount, analysisStatus }) => {
                      const active = f.id === selectedFileId;
                      const downloadingThis =
                        busyArtifactActionKey === `dl:${challengeId}:${f.id}`;
                      const deletingThis =
                        busyArtifactActionKey === `del:${challengeId}:${f.id}`;
                      const confirmingDelete = confirmDeleteFileId === f.id;
                      const deleteImpact = confirmingDelete
                        ? computeFileDeleteImpact(f.id, files, findings, jobs)
                        : null;
                      return (
                        <div
                          key={f.id}
                          className="rounded-md border border-l-[3px] p-2.5 text-xs transition-colors"
                          style={
                            active
                              ? {
                                  borderColor: "var(--status-info-border)",
                                  borderLeftColor: "var(--accent-secondary)",
                                  background: "var(--accent-secondary-soft)",
                                }
                              : {
                                  borderColor: "var(--border-subtle)",
                                  background: "var(--surface-code)",
                                }
                          }
                        >
                          <button
                            type="button"
                            aria-pressed={active}
                            onClick={() => selectArtifactInChallenge(f.id)}
                            className="w-full text-left"
                          >
                            <div className="grid min-w-0 gap-1">
                              <span className="truncate font-mono font-medium text-slate-200">
                                {f.original_filename}
                              </span>
                              <div className="flex min-w-0 flex-wrap items-center gap-1">
                                {f.is_extracted_child ? (
                                  <Badge tone="violet">EXTRACTED • D1</Badge>
                                ) : null}
                                {childCount > 0 ? (
                                  <Badge tone="cyan">CHILDREN: {childCount}</Badge>
                                ) : null}
                                {analysisStatus === "analyzed" ? (
                                  <Badge tone="success">ANALYZED</Badge>
                                ) : analysisStatus === "pending" ? (
                                  <Badge tone="neutral">ON-DEMAND</Badge>
                                ) : null}
                                {f.is_notable ? <Badge tone="warn">NOTABLE</Badge> : null}
                                <span className="font-mono text-[10px] text-slate-400">
                                  {f.size_bytes} B
                                </span>
                              </div>
                            </div>
                            <div className="mt-1 flex items-center justify-between gap-2 text-[10px] text-slate-500">
                              <span className="truncate">{f.detected_mime}</span>
                              <span className="font-mono">{f.sha256.slice(0, 12)}</span>
                            </div>
                            {parentFilename ? (
                              <div className="mt-1 truncate font-mono text-[10px] text-violet-300/90">
                                ↳ Extracted from: {parentFilename}
                              </div>
                            ) : null}
                          </button>
                          <div className="mt-2 flex flex-wrap items-center justify-end gap-1.5 border-t border-slate-800/70 pt-1.5">
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={downloadingThis || deletingThis}
                              onClick={() => void handleDownloadChallengeFile(f)}
                              className="shrink-0 whitespace-nowrap px-2 py-0.5 text-[11px]"
                            >
                              <Download className="h-3 w-3 shrink-0" />
                              {downloadingThis ? "Downloading..." : "Download"}
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={!artifactControls.canDelete || deletingThis || downloadingThis}
                              title={
                                !artifactControls.canDelete
                                  ? artifactControls.notice ?? undefined
                                  : undefined
                              }
                              onClick={() => {
                                setFileActionError(null);
                                setConfirmDeleteFileId((prev) => (prev === f.id ? null : f.id));
                              }}
                              className="shrink-0 whitespace-nowrap px-2 py-0.5 text-[11px] text-rose-300 hover:text-rose-200"
                            >
                              <Trash2 className="h-3 w-3 shrink-0" />
                              {deletingThis ? "Deleting..." : "Delete"}
                            </Button>
                          </div>

                          {confirmingDelete && deleteImpact ? (
                            <div className="mt-2 space-y-2 rounded-md border border-rose-500/30 bg-rose-950/20 p-2.5 text-[11px]">
                              <div className="font-semibold text-rose-200">
                                Delete artifact{" "}
                                <span className="font-mono text-slate-100">
                                  &quot;{f.original_filename}&quot;
                                </span>
                                ?
                              </div>
                              {deleteImpact.warnings.length > 0 ? (
                                <ul className="list-disc space-y-1 pl-4 text-amber-200">
                                  {deleteImpact.warnings.map((w, idx) => (
                                    <li key={idx}>{w}</li>
                                  ))}
                                </ul>
                              ) : (
                                <p className="text-slate-400">
                                  Shared content-addressed blobs remain preserved if referenced
                                  elsewhere.
                                </p>
                              )}
                              <div className="flex items-center justify-end gap-2 pt-1">
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={deletingThis}
                                  onClick={() => setConfirmDeleteFileId(null)}
                                  className="px-2 py-0.5 text-[11px]"
                                >
                                  Cancel
                                </Button>
                                <Button
                                  type="button"
                                  variant="danger"
                                  disabled={
                                    !artifactControls.canDelete ||
                                    deletingThis ||
                                    deleteImpact.isBlockedClientSide
                                  }
                                  onClick={() => void handleDeleteChallengeFile(f)}
                                  className="px-2.5 py-0.5 text-[11px]"
                                >
                                  {deletingThis ? "Deleting..." : "Confirm Delete"}
                                </Button>
                              </div>
                            </div>
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })()
          )}
        </Panel>

        {/* Center Tabs */}
        <Panel className="min-w-0 p-3 sm:p-4">
          <div
            className="no-scrollbar mb-4 flex gap-0.5 overflow-x-auto border-b pb-2"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            {(
              [
                ["overview", "Overview & Flags"],
                ["analysis", "Analysis"],
                ["hex", "Hex Viewer"],
                ["jobs", "Jobs & Tools"],
                ["findings", "Findings & Notes"],
                ["writeup", "Writeup & Report"],
                ["graph", "Investigation Graph"],
                ["scripts", "Safe Scripts"],
                ["timeline", "Timeline"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={tab === key}
                onClick={() => setTab(key)}
                className="shrink-0 rounded-md px-2 py-1 text-[11px] font-medium transition-colors"
                style={{
                  background: tab === key ? "var(--accent-secondary-soft)" : "transparent",
                  color: tab === key ? "var(--ink-primary)" : "var(--ink-muted)",
                  boxShadow: tab === key ? "inset 0 -2px 0 var(--accent-secondary)" : "none",
                }}
              >
                {label}
              </button>
            ))}
          </div>

          {tab === "overview" ? (
            <div className="space-y-5">
              {challenge.status !== "archived" && <AssistantPanel key={actorId + challenge.id} actorId={actorId} challengeId={challenge.id} />}
              <div>
                <h3 className="mb-1 text-xs font-semibold text-slate-400">Description</h3>
                <p className="whitespace-pre-wrap rounded-md border border-slate-800 bg-[#06090E] p-3 text-xs text-slate-200">
                  {challenge.description || "No description recorded."}
                </p>
              </div>

              {challenge.remote_info ? (
                <div>
                  <h3 className="mb-1 text-xs font-semibold text-slate-400">
                    Remote Connection (Inert Reference)
                  </h3>
                  <pre className="overflow-auto rounded-md border border-slate-800 bg-[#06090E] p-3 font-mono text-xs text-amber-300">
                    {challenge.remote_info}
                  </pre>
                </div>
              ) : null}

              <div>
                <h3 className="mb-1 text-xs font-semibold text-slate-400">Flag Format Pattern</h3>
                <div className="rounded-md border border-slate-800 bg-[#06090E] px-3 py-2 font-mono text-xs text-slate-300">
                  {challenge.flag_format_regex ? (
                    <span className="text-cyan-300">{challenge.flag_format_regex}</span>
                  ) : (
                    <span className="text-slate-500">
                      Default built-in CTF&#123;...&#125; / FLAG&#123;...&#125; patterns
                    </span>
                  )}
                </div>
              </div>

              {selectedFile ? (
                <div>
                  <h3 className="mb-1 text-xs font-semibold text-slate-400">
                    Selected Artifact Digests
                  </h3>
                  <div className="space-y-1 break-all rounded-md border border-slate-800 bg-[#06090E] p-3 font-mono text-[11px] text-slate-300">
                    <div>SHA256: {selectedFile.sha256}</div>
                    <div>SHA1:   {selectedFile.sha1}</div>
                    <div>MD5:    {selectedFile.md5}</div>
                    <div className="text-slate-400">Magic:  {selectedFile.magic_description}</div>
                  </div>
                </div>
              ) : null}

              {/* Encrypted Flags */}
              <div
                className="space-y-3 rounded-lg border p-3 sm:p-4"
                style={{
                  borderColor: "var(--status-ok-border)",
                  background: "var(--surface-base)",
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>
                    <Lock className="h-3.5 w-3.5" style={{ color: "var(--status-ok)" }} />
                    Encrypted Flag Vault ({flags.length})
                  </h3>
                  <span className="font-mono text-[11px] text-slate-500">
                    MultiFernet + HMAC-SHA256 deduplicated
                  </span>
                </div>

                {flagActionNotice ? (
                  <div
                    role="status"
                    className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300"
                  >
                    {flagActionNotice}
                  </div>
                ) : null}

                {offerRevertSolvedPrompt && challenge.status === "solved" ? (
                  <div
                    role="status"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                  >
                    <span>
                      No confirmed flags remain on this solved challenge. Revert status back to
                      investigating?
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={statusUpdating}
                        onClick={() => void handleStatusChange("investigating")}
                        className="px-2.5 py-1 text-xs"
                      >
                        {statusUpdating ? "Reverting..." : "Revert to Investigating"}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        disabled={statusUpdating}
                        onClick={() => setOfferRevertSolvedPrompt(false)}
                        className="px-2 py-1 text-xs"
                      >
                        Keep Solved
                      </Button>
                    </div>
                  </div>
                ) : null}

                {flagFormError ? (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300"
                  >
                    {flagFormError}
                  </div>
                ) : null}

                <form
                  onSubmit={handleAddFlag}
                  noValidate
                  className="space-y-2 rounded-md border border-slate-800 bg-[#06090E] p-3"
                >
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                    <Input
                      aria-label="Flag value"
                      placeholder="Record flag or candidate (encrypted at rest via MultiFernet)..."
                      value={flagDraft.value}
                      disabled={busyEvidenceKey === `create-flag:${challengeId}`}
                      onChange={(e) => {
                        setFlagDraft((prev) => ({ ...prev, value: e.target.value }));
                        if (flagFormError) setFlagFormError(null);
                      }}
                      className="md:col-span-2"
                    />
                    <select
                      aria-label="Manual flag status"
                      value={flagDraft.status}
                      disabled={busyEvidenceKey === `create-flag:${challengeId}`}
                      onChange={(e) => {
                        const nextSt = e.target.value as ManualFlagDraft["status"];
                        setFlagDraft((prev) => ({
                          ...prev,
                          status: nextSt,
                          markChallengeSolved:
                            nextSt === "confirmed" && challenge.status !== "archived",
                        }));
                      }}
                      className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      <option value="candidate">Save as Candidate</option>
                      <option value="confirmed">Save as Confirmed</option>
                    </select>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={busyEvidenceKey === `create-flag:${challengeId}`}
                      className="text-xs"
                    >
                      <Flag className="h-3.5 w-3.5" />
                      {busyEvidenceKey === `create-flag:${challengeId}`
                        ? "Saving..."
                        : flagDraft.status === "confirmed"
                          ? "Save Confirmed"
                          : "Save Candidate"}
                    </Button>
                  </div>
                  {flagDraft.status === "confirmed" && challenge.status !== "archived" ? (
                    <label className="inline-flex items-center gap-2 text-[11px] text-slate-300">
                      <input
                        type="checkbox"
                        checked={flagDraft.markChallengeSolved}
                        onChange={(e) =>
                          setFlagDraft((prev) => ({
                            ...prev,
                            markChallengeSolved: e.target.checked,
                          }))
                        }
                        className="accent-emerald-400"
                      />
                      Mark challenge as solved upon confirmation
                    </label>
                  ) : null}
                </form>

                {flags.length === 0 ? (
                  <div className="rounded-md border border-slate-800/80 bg-[#06090E] px-3 py-3 text-xs text-slate-500">
                    No flags or candidates vaulted yet. Analyzer, Job, Lab, and manual candidates
                    appear here in masked form.
                  </div>
                ) : (
                  flags.map((fl) => {
                    const revealedValue = unwrapScopedChallengeData(
                      revealedMap[fl.id] ?? null,
                      challengeId,
                    );
                    const pres = deriveFlagCardPresentation(fl, revealedValue);
                    const statusBusy =
                      busyEvidenceKey === `flag-status:${challengeId}:${fl.id}`;
                    const revealBusy =
                      busyEvidenceKey === `reveal-flag:${challengeId}:${fl.id}`;

                    return (
                      <div
                        key={fl.id}
                        className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
                          pres.normalizedStatus === "confirmed"
                            ? "border-emerald-500/35 border-l-[3px] border-l-emerald-400 bg-emerald-950/15"
                            : pres.normalizedStatus === "rejected"
                              ? "border-rose-500/25 border-l-[3px] border-l-rose-400 bg-[#06090E]"
                              : "border-slate-800 bg-[#06090E]"
                        }`}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={pres.statusTone}>{pres.statusLabel}</Badge>
                          <Badge tone="neutral">{pres.sourceBadgeLabel}</Badge>
                          <Badge tone={pres.isRevealed ? "warn" : "neutral"}>
                            {pres.isRevealed ? "REVEALED" : "MASKED"}
                          </Badge>
                          <span
                            className={`break-all font-mono ${
                              pres.normalizedStatus === "rejected" && !pres.isRevealed
                                ? "line-through text-slate-400"
                                : pres.isRevealed
                                  ? "text-amber-200"
                                  : "text-slate-200"
                            }`}
                          >
                            {pres.displayValue}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          {pres.isRevealed ? (
                            <Button
                              type="button"
                              variant="secondary"
                              onClick={() => handleHideRevealedFlag(fl.id)}
                              className="px-2 py-1 text-xs"
                            >
                              <EyeOff className="h-3.5 w-3.5" />
                              Hide
                            </Button>
                          ) : (
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={revealBusy || statusBusy}
                              onClick={() => void handleReveal(fl.id)}
                              className="px-2 py-1 text-xs"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              {revealBusy ? "Revealing..." : "Reveal"}
                            </Button>
                          )}

                          {pres.canConfirm ? (
                            <Button
                              type="button"
                              variant="secondary"
                              disabled={statusBusy}
                              onClick={() =>
                                void handleTransitionFlagStatus(fl.id, "confirmed")
                              }
                              className="px-2 py-1 text-xs"
                            >
                              {statusBusy ? "Updating..." : "Confirm"}
                            </Button>
                          ) : null}

                          {pres.canRestoreCandidate ? (
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={statusBusy}
                              onClick={() =>
                                void handleTransitionFlagStatus(fl.id, "candidate")
                              }
                              className="px-2 py-1 text-xs"
                            >
                              {pres.normalizedStatus === "rejected"
                                ? "Restore Candidate"
                                : "Mark Candidate"}
                            </Button>
                          ) : null}

                          {pres.canReject ? (
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={statusBusy}
                              onClick={() =>
                                void handleTransitionFlagStatus(fl.id, "rejected")
                              }
                              className="px-2 py-1 text-xs text-rose-300 hover:text-rose-200"
                            >
                              Reject
                            </Button>
                          ) : null}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Hints */}
              <div className="space-y-2.5 border-t border-slate-800 pt-4">
                <h3 className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <Lightbulb className="h-3.5 w-3.5 text-amber-400" />
                  Hints ({hints.length})
                </h3>

                {hintFormError ? (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300"
                  >
                    {hintFormError}
                  </div>
                ) : null}

                <form
                  onSubmit={handleAddHint}
                  noValidate
                  className="space-y-2 rounded-md border border-slate-800 bg-[#06090E] p-3"
                >
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                    <Input
                      placeholder="Hint title *"
                      value={hintDraft.title}
                      disabled={addingHint}
                      onChange={(e) => {
                        setHintDraft((prev) => ({ ...prev, title: e.target.value }));
                        if (hintFormError) setHintFormError(null);
                      }}
                      className="md:col-span-2"
                      required
                    />
                    <Input
                      placeholder="Unlock cost pts (optional)"
                      inputMode="numeric"
                      value={hintDraft.costPoints}
                      disabled={addingHint}
                      onChange={(e) => {
                        setHintDraft((prev) => ({ ...prev, costPoints: e.target.value }));
                        if (hintFormError) setHintFormError(null);
                      }}
                    />
                    <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-2.5 py-1.5 text-xs text-slate-300">
                      <input
                        type="checkbox"
                        checked={hintDraft.isUnlocked}
                        disabled={addingHint}
                        onChange={(e) =>
                          setHintDraft((prev) => ({ ...prev, isUnlocked: e.target.checked }))
                        }
                        className="accent-cyan-400"
                      />
                      Unlocked
                    </label>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Input
                      placeholder="Hint content..."
                      value={hintDraft.content}
                      disabled={addingHint}
                      onChange={(e) => {
                        setHintDraft((prev) => ({ ...prev, content: e.target.value }));
                        if (hintFormError) setHintFormError(null);
                      }}
                      className="flex-1"
                    />
                    <Button type="submit" variant="secondary" disabled={addingHint}>
                      {addingHint ? "Adding..." : "Add Hint"}
                    </Button>
                  </div>
                </form>

                {hints.map((h) => {
                  const isEditingThis = editingHintId === h.id;
                  const savingThis = busyHintKey === `hint:${challengeId}:${h.id}`;
                  const unlockingThis = busyHintKey === `unlock:${challengeId}:${h.id}`;

                  return (
                    <div
                      key={h.id}
                      className="space-y-2 rounded-md border border-slate-800 bg-[#06090E] px-3 py-2.5 text-xs"
                    >
                      {isEditingThis ? (
                        <form
                          onSubmit={(ev) => void handleSaveEditedHint(ev, h.id)}
                          noValidate
                          className="space-y-2"
                        >
                          {editingHintError ? (
                            <div
                              role="alert"
                              className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300"
                            >
                              {editingHintError}
                            </div>
                          ) : null}
                          <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                            <Input
                              aria-label="Edit hint title"
                              value={editingHintDraft.title}
                              disabled={savingThis}
                              onChange={(e) => {
                                setEditingHintDraft((prev) => ({
                                  ...prev,
                                  title: e.target.value,
                                }));
                                if (editingHintError) setEditingHintError(null);
                              }}
                              className="md:col-span-2"
                              required
                            />
                            <Input
                              aria-label="Edit hint cost"
                              placeholder="Cost pts (optional)"
                              inputMode="numeric"
                              value={editingHintDraft.costPoints}
                              disabled={savingThis}
                              onChange={(e) => {
                                setEditingHintDraft((prev) => ({
                                  ...prev,
                                  costPoints: e.target.value,
                                }));
                                if (editingHintError) setEditingHintError(null);
                              }}
                            />
                            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-2.5 py-1.5 text-xs text-slate-300">
                              <input
                                type="checkbox"
                                checked={editingHintDraft.isUnlocked}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingHintDraft((prev) => ({
                                    ...prev,
                                    isUnlocked: e.target.checked,
                                  }))
                                }
                                className="accent-cyan-400"
                              />
                              Unlocked
                            </label>
                          </div>
                          <textarea
                            aria-label="Edit hint content"
                            rows={2}
                            placeholder={
                              editingHintDraft.preserveLockedContent
                                ? "Locked content concealed — leave blank to preserve existing content, or type to replace..."
                                : "Hint content..."
                            }
                            value={editingHintDraft.content}
                            disabled={savingThis}
                            onChange={(e) => {
                              setEditingHintDraft((prev) => ({
                                ...prev,
                                content: e.target.value,
                                preserveLockedContent: false,
                              }));
                              if (editingHintError) setEditingHintError(null);
                            }}
                            className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-2.5 py-1.5 text-xs text-slate-100"
                          />
                          <div className="flex justify-end gap-2">
                            <Button
                              type="button"
                              variant="ghost"
                              disabled={savingThis}
                              onClick={() => {
                                setEditingHintId(null);
                                setEditingHintError(null);
                              }}
                              className="px-2.5 py-1 text-xs"
                            >
                              Cancel
                            </Button>
                            <Button
                              type="submit"
                              variant="primary"
                              disabled={savingThis}
                              className="px-2.5 py-1 text-xs"
                            >
                              {savingThis ? "Saving..." : "Save Hint"}
                            </Button>
                          </div>
                        </form>
                      ) : (
                        <>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-medium text-slate-200">{h.title}</span>
                              <Badge tone={h.is_unlocked ? "success" : "warn"}>
                                {h.is_unlocked ? "Unlocked" : "Locked"}
                              </Badge>
                              {h.cost_points !== null ? (
                                <Badge tone="neutral">{h.cost_points} pts</Badge>
                              ) : null}
                            </div>
                            <div className="flex items-center gap-1.5">
                              {!h.is_unlocked ? (
                                <Button
                                  type="button"
                                  variant="secondary"
                                  disabled={unlockingThis}
                                  onClick={() => void handleUnlockHint(h)}
                                  className="px-2 py-1 text-[11px]"
                                >
                                  <Eye className="h-3 w-3" />
                                  {unlockingThis ? "Unlocking..." : "Unlock Hint"}
                                </Button>
                              ) : null}
                              <Button
                                type="button"
                                variant="ghost"
                                onClick={() => handleStartEditHint(h)}
                                className="px-2 py-1 text-[11px]"
                              >
                                <Pencil className="h-3 w-3" />
                                Edit
                              </Button>
                            </div>
                          </div>
                          {h.is_unlocked ? (
                            <div className="whitespace-pre-wrap text-slate-300">
                              {toSafePlainTextDisplay(h.content, "(no hint content)")}
                            </div>
                          ) : (
                            <div className="italic text-slate-500">
                              Hint content concealed while locked — click Unlock Hint to reveal.
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}

          {tab === "analysis" ? (
            <AnalysisPanel
              run={activeAnalysisRun}
              challengeId={challengeId}
              selectedFile={selectedFile}
              loading={analysisLoading}
              error={analysisError}
              readOnlyArchived={!artifactControls.canAnalyze}
              onRerun={() => {
                if (!selectedFileId || !artifactControls.canAnalyze) return;
                const targetFid = selectedFileId;
                const req = trackerRef.current.beginAnalysisRequest(challengeId, targetFid);
                setAnalysisLoading(true);
                setAnalysisError(null);
                void api
                  .triggerFileAnalysis(challengeId, targetFid)
                  .then((r) => {
                    if (!req.isCurrent()) return;
                    setAnalysisState({
                      challengeId,
                      fileId: targetFid,
                      data: r,
                    });
                    return refreshAll(challengeId);
                  })
                  .catch((err) => {
                    if (req.isCurrent()) {
                      setAnalysisError(
                        err instanceof ApiClientError ? err.message : "Failed to rerun analysis",
                      );
                    }
                  })
                  .finally(() => {
                    if (req.isCurrent()) {
                      setAnalysisLoading(false);
                    }
                  });
              }}
            />
          ) : null}

          {tab === "hex" ? (
            !selectedFile ? (
              <EmptyState
                icon={<FileCode2 className="h-5 w-5" />}
                title="Select a file to inspect hex bytes"
                description="Choose an uploaded artifact from the left explorer."
              />
            ) : (
              <div className="space-y-3">
                {/* Hex Pagination & Jump Controls */}
                <div className="flex flex-wrap items-end justify-between gap-3 rounded-md border border-slate-800 bg-[#06090E] p-3">
                  <div className="flex flex-wrap items-end gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={hexLoading || !hexPagination.canPrev}
                      onClick={() => handleHexStepOffset(hexPagination.prevOffset, selectedFile)}
                      className="px-2.5 py-1.5 text-xs"
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                      Prev
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={hexLoading || !hexPagination.canNext}
                      onClick={() => handleHexStepOffset(hexPagination.nextOffset, selectedFile)}
                      className="px-2.5 py-1.5 text-xs"
                    >
                      Next
                      <ChevronRight className="h-3.5 w-3.5" />
                    </Button>

                    <div>
                      <label className="mb-1 block text-[10px] font-medium uppercase tracking-wider text-slate-400">
                        Window Size
                      </label>
                      <select
                        aria-label="Hex window size"
                        value={hexLimit}
                        disabled={hexLoading}
                        onChange={(e) =>
                          handleHexLimitChange(Number(e.target.value), effectiveHexTotalSize)
                        }
                        className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 font-mono text-xs text-slate-100 disabled:opacity-50"
                      >
                        {WORKSPACE_HEX_WINDOW_SIZES.map((sz) => (
                          <option key={sz} value={sz}>
                            {sz} B
                          </option>
                        ))}
                      </select>
                    </div>

                    <form
                      onSubmit={(e) => handleHexJumpSubmit(e, selectedFile, effectiveHexTotalSize)}
                      className="flex items-end gap-1.5"
                    >
                      <div className="w-36">
                        <label className="mb-1 block text-[10px] font-medium uppercase tracking-wider text-slate-400">
                          Jump to Offset
                        </label>
                        <Input
                          aria-label="Jump to offset"
                          placeholder="0 or 0x200"
                          value={hexJumpInput}
                          disabled={hexLoading}
                          onChange={(e) => setHexJumpInput(e.target.value)}
                          className="py-1 font-mono text-xs"
                        />
                      </div>
                      <Button
                        type="submit"
                        variant="secondary"
                        disabled={hexLoading}
                        className="px-2.5 py-1.5 text-xs"
                      >
                        Jump
                      </Button>
                    </form>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {hexLoading ? <Badge tone="cyan">Loading slice...</Badge> : null}
                    {activeHexPage ? (
                      <Badge tone={hexIsRedacted ? "warn" : "neutral"}>
                        {hexIsRedacted
                          ? `Redacted (${activeHexPage.redacted_spans_count} ${
                              activeHexPage.redacted_spans_count === 1 ? "span" : "spans"
                            })`
                          : "No redactions in window"}
                      </Badge>
                    ) : null}
                  </div>
                </div>

                {/* Current Offset, Window Size & File Metadata Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                  <span className="truncate font-mono text-slate-300">
                    {selectedFile.original_filename}
                  </span>
                  <span className="font-mono">
                    Offset {formatHexOffset(hexPagination.offset)} ({hexPagination.offset}) &middot;{" "}
                    Window {hexPagination.limit} B &middot;{" "}
                    {activeHexPage ? (
                      activeHexPage.bytes_returned > 0 ? (
                        <>
                          Bytes {hexPagination.startByte}&ndash;{hexPagination.endByteInclusive} of{" "}
                          {hexPagination.totalSize} B
                        </>
                      ) : (
                        <>0 of {hexPagination.totalSize} B</>
                      )
                    ) : (
                      <>File size {effectiveHexTotalSize} B</>
                    )}
                  </span>
                </div>

                {hexBoundaryNotice ? (
                  <div
                    role="status"
                    className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200"
                  >
                    {hexBoundaryNotice}
                  </div>
                ) : null}

                {hexError ? (
                  <div
                    role="alert"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                  >
                    <span>{hexError}</span>
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={hexLoading}
                      onClick={() =>
                        void fetchHexSlice(challengeId, selectedFile.id, hexOffset, hexLimit)
                      }
                      className="px-2.5 py-1 text-xs"
                    >
                      <RotateCw className="h-3 w-3" />
                      Retry
                    </Button>
                  </div>
                ) : null}

                {hexIsRedacted && activeHexPage ? (
                  <div
                    role="status"
                    className="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                  >
                    <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                    <span>
                      <strong>Flag Redaction Active:</strong> {activeHexPage.redacted_spans_count}{" "}
                      flag span{activeHexPage.redacted_spans_count === 1 ? "" : "s"} in or crossing
                      this slice replaced in-place with <code className="font-mono">*</code> (
                      <code className="font-mono">0x2a</code>) across hexadecimal and ASCII output
                      while preserving exact file offsets.
                    </span>
                  </div>
                ) : null}

                {!activeHexPage && hexLoading ? (
                  <Skeleton className="h-56 w-full" />
                ) : activeHexPage ? (
                  activeHexPage.lines.length === 0 ? (
                    <EmptyState
                      icon={<FileCode2 className="h-5 w-5" />}
                      title="No bytes in selected range"
                      description="This artifact is empty or the requested offset is at the end of the file."
                    />
                  ) : (
                    <div className="max-h-96 overflow-auto rounded-md border border-slate-800 bg-[#06090E] p-3 font-mono text-[11px] leading-5">
                      <div className="mb-1 grid w-max min-w-full grid-cols-[10ch_47ch_16ch] gap-4 border-b border-slate-800/80 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        <span>Offset</span>
                        <span>Hex Bytes (00..0F)</span>
                        <span>ASCII</span>
                      </div>
                      {activeHexPage.lines.map((line) => (
                        <div
                          key={line.offset}
                          className="grid w-max min-w-full grid-cols-[10ch_47ch_16ch] gap-4 whitespace-pre"
                        >
                          <span className="text-cyan-400/80">{line.offset_hex}</span>
                          <span className="text-slate-300">{padHexBytesColumn(line.hex)}</span>
                          <span className="text-slate-400">{padAsciiColumn(line.ascii)}</span>
                        </div>
                      ))}
                    </div>
                  )
                ) : null}
              </div>
            )
          ) : null}

          {tab === "jobs" ? (
            <div className="space-y-4">
              {artifactControls.isArchived && artifactControls.notice ? (
                <div
                  role="status"
                  className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                >
                  {artifactControls.notice}
                </div>
              ) : null}

              {!selectedFile ? (
                <EmptyState
                  icon={<Play className="h-5 w-5" />}
                  title="Select a file to run allowlisted tools"
                  description="Upload or choose a challenge file on the left before launching any of the 11 allowlisted offline tools."
                />
              ) : (
                (() => {
                  const selectedToolMeta = toolsRegistry.find((t) => t.tool_id === toolId) ?? null;
                  const toolBlockedByConfinement = Boolean(
                    selectedToolMeta && selectedToolMeta.require_confinement && !selectedToolMeta.confinement_active,
                  );
                  const toolUnavailable = Boolean(selectedToolMeta && !selectedToolMeta.available);
                  const toolState = selectedToolMeta ? describeToolState(selectedToolMeta) : null;
                  const canExecuteSelectedTool = artifactControls.canRunJobs && !toolUnavailable;
                  const isToolDisabled = (id: AllowlistedToolId): boolean => {
                    const meta = toolsRegistry.find((t) => t.tool_id === id);
                    return Boolean(meta && !meta.available);
                  };
                  return (
                <div className="space-y-3 rounded-md border border-slate-800 bg-[#06090E] p-3">
                  {toolBlockedByConfinement ? (
                    <div
                      role="alert"
                      className="rounded-md border border-l-[3px] border-amber-500/40 border-l-amber-400 bg-amber-500/10 px-3 py-2.5 text-xs font-medium leading-relaxed text-amber-100"
                    >
                      <ShieldAlert aria-hidden="true" className="mr-1.5 inline size-4 align-text-bottom text-amber-300" />
                      bwrap+seccomp confinement is currently unavailable on this host; confined tool{" "}
                      <span className="font-mono">{toolId}</span> is blocked (fail-closed).
                    </div>
                  ) : toolUnavailable ? (
                    <div
                      role="alert"
                      data-testid="tool-unavailable-reason"
                      className="rounded-md border border-l-[3px] border-amber-500/40 border-l-amber-400 bg-amber-500/10 px-3 py-2.5 text-xs font-medium leading-relaxed text-amber-100"
                    >
                      <span className="font-mono">{toolId}</span> cannot run.{" "}
                      {toolState?.detail ?? toolState?.label}
                    </div>
                  ) : null}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <label
                        htmlFor="ws-tool-select"
                        className="text-xs font-medium text-slate-300"
                      >
                        Tool
                      </label>
                      <select
                        id="ws-tool-select"
                        aria-label="Tool"
                        value={toolId}
                        disabled={runningJob || !artifactControls.canRunJobs}
                        onChange={(e) => {
                          setToolId(e.target.value as AllowlistedToolId);
                          setToolParamFieldErrors({});
                          setToolLaunchError(null);
                        }}
                        className="rounded-md border border-slate-700 bg-[#121A26] px-3 py-1.5 text-xs text-slate-100 disabled:opacity-50"
                      >
                        <option value="file" disabled={isToolDisabled("file")}>file (libmagic)</option>
                        <option value="strings" disabled={isToolDisabled("strings")}>GNU strings</option>
                        <option value="exiftool" disabled={isToolDisabled("exiftool")}>ExifTool</option>
                        <option value="binwalk" disabled={isToolDisabled("binwalk")}>Binwalk (read-only scan)</option>
                        <option value="tshark" disabled={isToolDisabled("tshark")}>TShark (offline PCAP)</option>
                        <option value="readelf" disabled={isToolDisabled("readelf")}>GNU readelf (bwrap)</option>
                        <option value="objdump" disabled={isToolDisabled("objdump")}>GNU objdump (bwrap)</option>
                        <option value="pdfid" disabled={isToolDisabled("pdfid")}>PDFiD (bwrap)</option>
                        <option value="sevenz" disabled={isToolDisabled("sevenz")}>7-Zip List-Only (bwrap)</option>
                        <option value="steghide_info" disabled={isToolDisabled("steghide_info")}>Steghide Info (bwrap)</option>
                        <option value="upx_info" disabled={isToolDisabled("upx_info")}>UPX Info (bwrap)</option>
                      </select>
                    </div>

                    <Button
                      variant="primary"
                      disabled={runningJob || !canExecuteSelectedTool}
                      onClick={() => {
                        if (!canExecuteSelectedTool) {
                          return;
                        }
                        const validated = validateAndBuildToolParams(toolId, toolParamsDrafts);
                        if (!validated.valid) {
                          setToolParamFieldErrors(validated.fieldErrors);
                          setToolLaunchError(validated.summaryError);
                          return;
                        }
                        setToolParamFieldErrors({});
                        setToolLaunchError(null);
                        const op = trackerRef.current.beginChallengeOp(challengeId);
                        setRunningJob(true);
                        void api
                          .submitJob(challengeId, {
                            tool_id: toolId,
                            file_id: selectedFile.id,
                            params: validated.params,
                          })
                          .then((created) => {
                            if (!op.isCurrent()) return;
                            setJobPollError(null);
                            setToolLaunchError(null);
                            activeJobIdRef.current = created.id;
                            setActiveJob(created);
                            setJobs((prev) => mergeJobIntoList(prev, created, challengeId));
                            if (isJobNonTerminal(created.status)) {
                              jobPollerRef.current?.trackJob(created, { forceRestart: true });
                              void refreshArtifactsAfterJob(challengeId);
                            } else {
                              void refreshArtifactsAfterJob(challengeId);
                            }
                          })
                          .catch((err) => {
                            if (op.isCurrent()) {
                              const rawMsg =
                                err instanceof ApiClientError
                                  ? err.message
                                  : "Failed to run allowlisted tool";
                              setToolLaunchError(
                                sanitizeJobErrorMessage(rawMsg) ?? "Failed to run allowlisted tool",
                              );
                            }
                          })
                          .finally(() => {
                            if (op.isCurrent()) {
                              setRunningJob(false);
                            }
                          });
                      }}
                    >
                      <Play className="h-3.5 w-3.5" />
                      Run on {selectedFile.original_filename}
                    </Button>
                  </div>

                  <ToolParametersForm
                    toolId={toolId}
                    drafts={toolParamsDrafts}
                    fieldErrors={toolParamFieldErrors}
                    disabled={runningJob || !canExecuteSelectedTool}
                    idPrefix="ws-tool"
                    onChangeDrafts={(updater) => {
                      setToolParamsDrafts(updater);
                      setToolParamFieldErrors({});
                      setToolLaunchError(null);
                    }}
                    onResetToolDraft={(tid) => {
                      setToolParamsDrafts((prev) => resetSingleToolParamsDraft(prev, tid));
                      setToolParamFieldErrors({});
                      setToolLaunchError(null);
                    }}
                  />

                  {toolLaunchError ? (
                    <div
                      role="alert"
                      className="flex items-center justify-between gap-2 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200"
                    >
                      <span>{toolLaunchError}</span>
                      <button
                        type="button"
                        onClick={() => setToolLaunchError(null)}
                        className="text-rose-300 underline hover:text-rose-100"
                      >
                        Dismiss
                      </button>
                    </div>
                  ) : null}
                </div>
                  );
                })()
              )}

              {jobPollError ? (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                >
                  <span>{jobPollError}</span>
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => {
                      setJobPollError(null);
                      jobPollerRef.current?.resetHaltedJobs();
                      void refreshAll(challengeId);
                    }}
                    className="px-2.5 py-1 text-xs"
                  >
                    <RotateCw className="h-3 w-3" />
                    Refresh Jobs
                  </Button>
                </div>
              ) : null}

              <div className="space-y-2">
                {jobs.map((j) => (
                  <div
                    key={j.id}
                    onClick={() => {
                      activeJobIdRef.current = j.id;
                      setActiveJob(j);
                    }}
                    className={`flex cursor-pointer flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
                      scopedActiveJob?.id === j.id
                        ? "border-cyan-400/40 bg-cyan-500/10"
                        : "border-slate-800 bg-[#06090E]"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-cyan-300">{j.tool_id}</span>
                      <Badge
                        tone={
                          j.status === "succeeded"
                            ? "success"
                            : isJobNonTerminal(j.status)
                              ? "cyan"
                              : j.status === "cancelled" || j.status === "timed_out"
                                ? "warn"
                                : "danger"
                        }
                      >
                        {j.status}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-2">
                      {isJobNonTerminal(j.status) ? (
                        <Button
                          variant="danger"
                          disabled={busyJobActionKey === `ws-cancel:${challengeId}:${j.id}`}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            const targetCid = challengeId;
                            const op = trackerRef.current.beginChallengeOp(targetCid);
                            void executeSingleFlightJobAction({
                              lockKey: `ws-cancel:${targetCid}:${j.id}`,
                              guard: editGuardRef.current,
                              isCurrentScope: () =>
                                op.isCurrent() && activeChallengeIdRef.current === targetCid,
                              actionApi: () => api.cancelJob(j.id),
                              fallbackError: "Failed to cancel job",
                              onBusyKeyChange: setBusyJobActionKey,
                              onErrorChange: setError,
                              onSuccess: (cancelled) => {
                                setJobPollError(null);
                                jobPollerRef.current?.trackJob(cancelled);
                                setJobs((prev) => mergeJobIntoList(prev, cancelled, targetCid));
                                setActiveJob((prev) =>
                                  prev?.id === cancelled.id ? cancelled : prev,
                                );
                                void refreshArtifactsAfterJob(targetCid);
                              },
                            });
                          }}
                          className="px-2 py-1 text-xs"
                        >
                          <Square className="h-3 w-3" />
                          {busyJobActionKey === `ws-cancel:${challengeId}:${j.id}`
                            ? "Cancelling..."
                            : "Cancel"}
                        </Button>
                      ) : (
                        <Button
                          variant="ghost"
                          disabled={
                            !artifactControls.canRunJobs ||
                            busyJobActionKey === `ws-rerun:${challengeId}:${j.id}`
                          }
                          onClick={(ev) => {
                            ev.stopPropagation();
                            if (!artifactControls.canRunJobs) {
                              return;
                            }
                            const targetCid = challengeId;
                            const op = trackerRef.current.beginChallengeOp(targetCid);
                            void executeSingleFlightJobAction({
                              lockKey: `ws-rerun:${targetCid}:${j.id}`,
                              guard: editGuardRef.current,
                              isCurrentScope: () =>
                                op.isCurrent() && activeChallengeIdRef.current === targetCid,
                              actionApi: () => api.rerunJob(j.id),
                              fallbackError: "Failed to rerun job",
                              onBusyKeyChange: setBusyJobActionKey,
                              onErrorChange: setError,
                              onSuccess: (nj) => {
                                setJobPollError(null);
                                activeJobIdRef.current = nj.id;
                                setActiveJob(nj);
                                setJobs((prev) => mergeJobIntoList(prev, nj, targetCid));
                                if (isJobNonTerminal(nj.status)) {
                                  jobPollerRef.current?.trackJob(nj, { forceRestart: true });
                                }
                                void refreshArtifactsAfterJob(targetCid);
                              },
                            });
                          }}
                          className="px-2 py-1 text-xs"
                        >
                          <RotateCw className="h-3 w-3" />
                          {busyJobActionKey === `ws-rerun:${challengeId}:${j.id}`
                            ? "Rerunning..."
                            : "Rerun"}
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {tab === "findings" ? (
            <div className="space-y-6">
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Findings ({findings.length})
                  </h3>
                  <span className="font-mono text-[11px] text-slate-500">
                    Challenge: {challenge.title}
                  </span>
                </div>

                {findingSuccessNotice ? (
                  <div
                    role="status"
                    className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300"
                  >
                    {findingSuccessNotice}
                  </div>
                ) : null}

                {findingFormError ? (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                  >
                    {findingFormError}
                  </div>
                ) : null}

                <form
                  noValidate
                  onSubmit={(e) => {
                    e.preventDefault();
                    const targetCid = challengeId;
                    const validFileIds = new Set(
                      files.filter((fl) => fl.challenge_id === targetCid).map((fl) => fl.id),
                    );
                    const validJobIds = new Set(
                      jobs.filter((jb) => jb.challenge_id === targetCid).map((jb) => jb.id),
                    );
                    const validated = validateFindingFormDraft(
                      findingDraft,
                      validFileIds,
                      validJobIds,
                    );
                    if (!validated.ok) {
                      setFindingFormError(validated.error);
                      setFindingSuccessNotice(null);
                      return;
                    }
                    const op = trackerRef.current.beginChallengeOp(targetCid);
                    setFindingSuccessNotice(null);
                    void executeScopedFindingMutation({
                      lockKey: `create-finding:${targetCid}`,
                      guard: editGuardRef.current,
                      isCurrentScope: () =>
                        op.isCurrent() && activeChallengeIdRef.current === targetCid,
                      mutateApi: () => api.createFinding(targetCid, validated.payload),
                      fallbackError: "Failed to save finding",
                      onBusyKeyChange: setBusyEvidenceKey,
                      onErrorChange: setFindingFormError,
                      onSuccess: async (created) => {
                        setFindings((prev) => mergeFindingIntoList(prev, created, targetCid));
                        setFindingDraft(createEmptyFindingDraft(challenge.category, null));
                        setShowCreateEvidenceJson(false);
                        setFindingSuccessNotice("Finding recorded.");
                        await refreshAll(targetCid, { preserveNullSelection: true });
                      },
                    });
                  }}
                  className="space-y-2.5 rounded-md border border-slate-800 bg-[#06090E] p-3"
                >
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-5">
                    <Input
                      aria-label="Finding title"
                      placeholder="Finding title *"
                      value={findingDraft.title}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) => {
                        setFindingDraft((prev) => ({ ...prev, title: e.target.value }));
                        if (findingFormError) setFindingFormError(null);
                      }}
                      className="md:col-span-2"
                      required
                    />
                    <select
                      aria-label="Finding category"
                      value={findingDraft.category}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) =>
                        setFindingDraft((prev) => ({ ...prev, category: e.target.value }))
                      }
                      className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      {CHALLENGE_CATEGORIES.map((cat) => (
                        <option key={cat} value={cat}>
                          {cat}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Finding severity"
                      value={findingDraft.severity}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) =>
                        setFindingDraft((prev) => ({
                          ...prev,
                          severity: e.target.value as FindingFormDraft["severity"],
                        }))
                      }
                      className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      {FINDING_SEVERITIES.map((sev) => (
                        <option key={sev} value={sev}>
                          severity: {sev}
                        </option>
                      ))}
                    </select>
                    <select
                      aria-label="Finding confidence"
                      value={findingDraft.confidence}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) =>
                        setFindingDraft((prev) => ({
                          ...prev,
                          confidence: e.target.value as FindingFormDraft["confidence"],
                        }))
                      }
                      className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      {FINDING_CONFIDENCES.map((conf) => (
                        <option key={conf} value={conf}>
                          confidence: {conf}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                    <div className="flex items-center gap-1.5">
                      <select
                        aria-label="Finding linked file"
                        value={findingDraft.fileId}
                        disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                        onChange={(e) =>
                          setFindingDraft((prev) => ({ ...prev, fileId: e.target.value }))
                        }
                        className="w-full rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value="">Linked artifact: (none)</option>
                        {files.map((fl) => (
                          <option key={fl.id} value={fl.id}>
                            {fl.original_filename} ({fl.size_bytes} B)
                          </option>
                        ))}
                      </select>
                      {selectedFile && findingDraft.fileId !== selectedFile.id ? (
                        <Button
                          type="button"
                          variant="ghost"
                          onClick={() =>
                            setFindingDraft((prev) => ({ ...prev, fileId: selectedFile.id }))
                          }
                          className="shrink-0 px-2 py-1 text-[11px]"
                        >
                          Use Active File
                        </Button>
                      ) : null}
                    </div>

                    <select
                      aria-label="Finding linked job"
                      value={findingDraft.jobId}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) =>
                        setFindingDraft((prev) => ({ ...prev, jobId: e.target.value }))
                      }
                      className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      <option value="">Linked job: (none)</option>
                      {jobs.map((jb) => (
                        <option key={jb.id} value={jb.id}>
                          {jb.tool_id} — {jb.status} ({jb.id.slice(0, 8)})
                        </option>
                      ))}
                    </select>
                  </div>

                  <textarea
                    rows={3}
                    placeholder="Evidence and technical finding notes (Markdown supported; flags auto-scrubbed server-side)..."
                    value={findingDraft.content}
                    disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                    onChange={(e) => {
                      setFindingDraft((prev) => ({ ...prev, content: e.target.value }));
                      if (findingFormError) setFindingFormError(null);
                    }}
                    className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 text-xs text-slate-100"
                  />

                  {showCreateEvidenceJson ? (
                    <textarea
                      aria-label="Finding evidence JSON"
                      rows={3}
                      placeholder='Optional structured evidence JSON, e.g. {"offset": "0x200", "tool": "binwalk"}'
                      value={findingDraft.evidenceJsonText}
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      onChange={(e) => {
                        setFindingDraft((prev) => ({ ...prev, evidenceJsonText: e.target.value }));
                        if (findingFormError) setFindingFormError(null);
                      }}
                      className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 font-mono text-[11px] text-slate-100"
                    />
                  ) : null}

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => setShowCreateEvidenceJson((prev) => !prev)}
                      className="text-[11px] text-cyan-300 underline hover:text-cyan-200"
                    >
                      {showCreateEvidenceJson ? "Hide Evidence JSON" : "+ Attach Evidence JSON"}
                    </button>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={busyEvidenceKey === `create-finding:${challengeId}`}
                      className="text-xs"
                    >
                      {busyEvidenceKey === `create-finding:${challengeId}`
                        ? "Recording..."
                        : "Record Finding"}
                    </Button>
                  </div>
                </form>

                {findings.length === 0 ? (
                  <EmptyState
                    icon={<FileText className="h-5 w-5" />}
                    title="No findings recorded yet"
                    description="Document technical evidence, offsets, cipher parameters, and linked artifacts/jobs here."
                  />
                ) : (
                  findings.map((f) => {
                    const isEditing = editingFindingId === f.id;
                    const isConfirmingDelete = confirmDeleteFindingId === f.id;
                    const savingThis = busyEvidenceKey === `edit-finding:${challengeId}:${f.id}`;
                    const deletingThis =
                      busyEvidenceKey === `delete-finding:${challengeId}:${f.id}`;
                    const meta = deriveFindingDisplayMetadata(f, files, jobs);
                    const evidenceOpen = Boolean(expandedEvidenceIds[f.id]);

                    return (
                      <div
                        key={f.id}
                        className="space-y-2.5 rounded-md border border-slate-800 bg-[#06090E] p-3 text-xs"
                      >
                        {isEditing ? (
                          <form
                            noValidate
                            onSubmit={(ev) => {
                              ev.preventDefault();
                              const targetCid = challengeId;
                              const validFileIds = new Set(
                                files
                                  .filter((fl) => fl.challenge_id === targetCid)
                                  .map((fl) => fl.id),
                              );
                              const { validJobIds } = buildSelectableFindingJobs(
                                jobs.filter((jb) => jb.challenge_id === targetCid),
                                f.job_id,
                              );
                              const validated = validateFindingFormDraft(
                                editingFindingDraft,
                                validFileIds,
                                validJobIds,
                              );
                              if (!validated.ok) {
                                setEditingFindingError(validated.error);
                                return;
                              }
                              const op = trackerRef.current.beginChallengeOp(targetCid);
                              void executeScopedFindingMutation({
                                lockKey: `edit-finding:${targetCid}:${f.id}`,
                                guard: editGuardRef.current,
                                isCurrentScope: () =>
                                  op.isCurrent() && activeChallengeIdRef.current === targetCid,
                                mutateApi: () =>
                                  api.updateFinding(targetCid, f.id, validated.payload),
                                fallbackError: "Failed to update finding",
                                onBusyKeyChange: setBusyEvidenceKey,
                                onErrorChange: setEditingFindingError,
                                onSuccess: (updated) => {
                                  setFindings((prev) =>
                                    mergeFindingIntoList(prev, updated, targetCid),
                                  );
                                  setEditingFindingId(null);
                                  setEditingFindingError(null);
                                  setFindingSuccessNotice("Finding updated.");
                                },
                              });
                            }}
                            className="space-y-2.5"
                          >
                            {editingFindingError ? (
                              <div
                                role="alert"
                                className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300"
                              >
                                {editingFindingError}
                              </div>
                            ) : null}

                            <div className="grid grid-cols-1 gap-2 md:grid-cols-5">
                              <Input
                                aria-label="Edit finding title"
                                value={editingFindingDraft.title}
                                disabled={savingThis}
                                onChange={(e) => {
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    title: e.target.value,
                                  }));
                                  if (editingFindingError) setEditingFindingError(null);
                                }}
                                className="md:col-span-2"
                                required
                              />
                              <select
                                aria-label="Edit finding category"
                                value={editingFindingDraft.category}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    category: e.target.value,
                                  }))
                                }
                                className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                              >
                                {CHALLENGE_CATEGORIES.map((cat) => (
                                  <option key={cat} value={cat}>
                                    {cat}
                                  </option>
                                ))}
                                {!(CHALLENGE_CATEGORIES as readonly string[]).includes(
                                  editingFindingDraft.category,
                                ) ? (
                                  <option value={editingFindingDraft.category}>
                                    {editingFindingDraft.category}
                                  </option>
                                ) : null}
                              </select>
                              <select
                                aria-label="Edit finding severity"
                                value={editingFindingDraft.severity}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    severity: e.target.value as FindingFormDraft["severity"],
                                  }))
                                }
                                className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                              >
                                {FINDING_SEVERITIES.map((sev) => (
                                  <option key={sev} value={sev}>
                                    severity: {sev}
                                  </option>
                                ))}
                              </select>
                              <select
                                aria-label="Edit finding confidence"
                                value={editingFindingDraft.confidence}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    confidence: e.target.value as FindingFormDraft["confidence"],
                                  }))
                                }
                                className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                              >
                                {FINDING_CONFIDENCES.map((conf) => (
                                  <option key={conf} value={conf}>
                                    confidence: {conf}
                                  </option>
                                ))}
                              </select>
                            </div>

                            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                              <select
                                aria-label="Edit finding linked file"
                                value={editingFindingDraft.fileId}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    fileId: e.target.value,
                                  }))
                                }
                                className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                              >
                                <option value="">Linked artifact: (none)</option>
                                {files.map((fl) => (
                                  <option key={fl.id} value={fl.id}>
                                    {fl.original_filename} ({fl.size_bytes} B)
                                  </option>
                                ))}
                              </select>

                              <select
                                aria-label="Edit finding linked job"
                                value={editingFindingDraft.jobId}
                                disabled={savingThis}
                                onChange={(e) =>
                                  setEditingFindingDraft((prev) => ({
                                    ...prev,
                                    jobId: e.target.value,
                                  }))
                                }
                                className="rounded-md border border-slate-700 bg-[#121A26] px-2.5 py-1.5 text-xs text-slate-100"
                              >
                                <option value="">Linked job: (none)</option>
                                {buildSelectableFindingJobs(jobs, f.job_id).options.map((opt) => (
                                  <option key={opt.id} value={opt.id}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                            </div>

                            <textarea
                              aria-label="Edit finding content"
                              rows={3}
                              value={editingFindingDraft.content}
                              disabled={savingThis}
                              onChange={(e) => {
                                setEditingFindingDraft((prev) => ({
                                  ...prev,
                                  content: e.target.value,
                                }));
                                if (editingFindingError) setEditingFindingError(null);
                              }}
                              className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 text-xs text-slate-100"
                            />

                            <textarea
                              aria-label="Edit finding evidence JSON"
                              rows={2}
                              placeholder="Optional structured evidence JSON ({...} or [...])"
                              value={editingFindingDraft.evidenceJsonText}
                              disabled={savingThis}
                              onChange={(e) => {
                                setEditingFindingDraft((prev) => ({
                                  ...prev,
                                  evidenceJsonText: e.target.value,
                                }));
                                if (editingFindingError) setEditingFindingError(null);
                              }}
                              className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 font-mono text-[11px] text-slate-100"
                            />

                            <div className="flex justify-end gap-2">
                              <Button
                                type="button"
                                variant="ghost"
                                disabled={savingThis}
                                onClick={() => {
                                  setEditingFindingId(null);
                                  setEditingFindingError(null);
                                }}
                                className="px-2.5 py-1 text-xs"
                              >
                                Cancel
                              </Button>
                              <Button
                                type="submit"
                                variant="primary"
                                disabled={savingThis}
                                className="px-2.5 py-1 text-xs"
                              >
                                {savingThis ? "Saving..." : "Save Finding"}
                              </Button>
                            </div>
                          </form>
                        ) : (
                          <>
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-semibold text-slate-100">{f.title}</span>
                                  <Badge tone="neutral">{f.category}</Badge>
                                  <Badge
                                    tone={
                                      f.severity === "high" || f.severity === "critical"
                                        ? "danger"
                                        : f.severity === "medium"
                                          ? "warn"
                                          : "cyan"
                                    }
                                  >
                                    {f.severity}
                                  </Badge>
                                  <Badge
                                    tone={
                                      f.confidence === "confirmed"
                                        ? "success"
                                        : f.confidence === "hypothesis"
                                          ? "warn"
                                          : "neutral"
                                    }
                                  >
                                    {f.confidence}
                                  </Badge>
                                </div>
                                <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                                  <span>
                                    Created {new Date(f.created_at).toLocaleString()}
                                  </span>
                                  {meta.wasUpdated ? (
                                    <span>
                                      • Updated {new Date(f.updated_at).toLocaleString()}
                                    </span>
                                  ) : null}
                                  <span>• Challenge: {challenge.title}</span>
                                </div>
                              </div>

                              <div className="flex items-center gap-1.5">
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={deletingThis}
                                  onClick={() => {
                                    setConfirmDeleteFindingId(null);
                                    setEditingFindingId(f.id);
                                    setEditingFindingDraft(buildFindingDraftFromModel(f));
                                    setEditingFindingError(null);
                                    setFindingSuccessNotice(null);
                                  }}
                                  className="px-2 py-0.5 text-[11px]"
                                >
                                  <Pencil className="h-3 w-3" />
                                  Edit
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={deletingThis}
                                  onClick={() =>
                                    setConfirmDeleteFindingId((prev) =>
                                      prev === f.id ? null : f.id,
                                    )
                                  }
                                  className="px-2 py-0.5 text-[11px] text-rose-300 hover:text-rose-200"
                                >
                                  <Trash2 className="h-3 w-3" />
                                  {deletingThis ? "Deleting..." : "Delete"}
                                </Button>
                              </div>
                            </div>

                            {(meta.linkedFileName ||
                              meta.missingLinkedFile ||
                              meta.linkedJobLabel ||
                              meta.missingLinkedJob ||
                              meta.hasEvidenceJson) ? (
                              <div className="flex flex-wrap items-center gap-1.5">
                                {meta.linkedFileName ? (
                                  <Badge tone="cyan">File: {meta.linkedFileName}</Badge>
                                ) : meta.missingLinkedFile ? (
                                  <Badge tone="neutral">File: detached</Badge>
                                ) : null}
                                {meta.linkedJobLabel ? (
                                  <Badge tone="violet">Job: {meta.linkedJobLabel}</Badge>
                                ) : meta.missingLinkedJob ? (
                                  <Badge tone="neutral">Job: unavailable</Badge>
                                ) : null}
                                {meta.hasEvidenceJson ? (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedEvidenceIds((prev) => ({
                                        ...prev,
                                        [f.id]: !prev[f.id],
                                      }))
                                    }
                                    className="rounded border border-slate-700 bg-[#121A26] px-2 py-0.5 font-mono text-[10px] text-cyan-300 hover:border-cyan-400/50"
                                  >
                                    {evidenceOpen ? "Hide Evidence JSON" : "View Evidence JSON"}
                                  </button>
                                ) : null}
                              </div>
                            ) : null}

                            {f.content ? (
                              <p className="whitespace-pre-wrap break-words text-slate-300">
                                {toSafePlainTextDisplay(f.content)}
                              </p>
                            ) : null}

                            {meta.hasEvidenceJson && evidenceOpen && meta.formattedEvidenceJson ? (
                              <pre className="max-h-48 overflow-auto rounded border border-slate-800 bg-[#0D131C] p-2.5 font-mono text-[11px] text-slate-200">
                                {meta.formattedEvidenceJson}
                              </pre>
                            ) : null}

                            {isConfirmingDelete ? (
                              <div className="space-y-2 rounded-md border border-rose-500/30 bg-rose-950/20 p-2.5 text-[11px]">
                                <div className="font-semibold text-rose-200">
                                  Delete finding{" "}
                                  <span className="font-mono text-slate-100">
                                    &quot;{f.title}&quot;
                                  </span>
                                  ?
                                </div>
                                <p className="text-slate-400">
                                  Only this finding record will be removed; linked challenge files,
                                  jobs, notes, and vaulted flags will remain intact.
                                </p>
                                <div className="flex justify-end gap-2">
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    disabled={deletingThis}
                                    onClick={() => setConfirmDeleteFindingId(null)}
                                    className="px-2 py-0.5 text-[11px]"
                                  >
                                    Cancel
                                  </Button>
                                  <Button
                                    type="button"
                                    variant="danger"
                                    disabled={deletingThis}
                                    onClick={() => {
                                      const targetCid = challengeId;
                                      const op = trackerRef.current.beginChallengeOp(targetCid);
                                      void executeScopedFindingMutation({
                                        lockKey: `delete-finding:${targetCid}:${f.id}`,
                                        guard: editGuardRef.current,
                                        isCurrentScope: () =>
                                          op.isCurrent() &&
                                          activeChallengeIdRef.current === targetCid,
                                        mutateApi: () => api.deleteFinding(targetCid, f.id),
                                        fallbackError: "Failed to delete finding",
                                        onBusyKeyChange: setBusyEvidenceKey,
                                        onErrorChange: setFindingFormError,
                                        onSuccess: async () => {
                                          setConfirmDeleteFindingId(null);
                                          setFindings((prev) =>
                                            prev.filter((item) => item.id !== f.id),
                                          );
                                          setFindingSuccessNotice("Finding deleted.");
                                          await refreshAll(targetCid, {
                                            preserveNullSelection: true,
                                          });
                                        },
                                      });
                                    }}
                                    className="px-2.5 py-0.5 text-[11px]"
                                  >
                                    {deletingThis ? "Deleting..." : "Confirm Delete"}
                                  </Button>
                                </div>
                              </div>
                            ) : null}
                          </>
                        )}
                      </div>
                    );
                  })
                )}
              </div>

              <div className="space-y-3 border-t border-slate-800 pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Investigation Notes ({notes.length})
                  </h3>
                  <span className="font-mono text-[11px] text-slate-500">
                    Pinned notes stay at top
                  </span>
                </div>

                {noteSuccessNotice ? (
                  <div
                    role="status"
                    className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300"
                  >
                    {noteSuccessNotice}
                  </div>
                ) : null}

                {noteFormError ? (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                  >
                    {noteFormError}
                  </div>
                ) : null}

                <form
                  noValidate
                  onSubmit={(e) => {
                    e.preventDefault();
                    const targetCid = challengeId;
                    const validated = validateNoteFormDraft(noteDraft);
                    if (!validated.ok) {
                      setNoteFormError(validated.error);
                      setNoteSuccessNotice(null);
                      return;
                    }
                    const op = trackerRef.current.beginChallengeOp(targetCid);
                    setNoteSuccessNotice(null);
                    void executeScopedFindingMutation({
                      lockKey: `create-note:${targetCid}`,
                      guard: editGuardRef.current,
                      isCurrentScope: () =>
                        op.isCurrent() && activeChallengeIdRef.current === targetCid,
                      mutateApi: () => api.createNote(targetCid, validated.payload),
                      fallbackError: "Failed to save note",
                      onBusyKeyChange: setBusyEvidenceKey,
                      onErrorChange: setNoteFormError,
                      onSuccess: async (created) => {
                        setNotes((prev) => mergeNoteIntoList(prev, created, targetCid));
                        setNoteDraft(createEmptyNoteDraft());
                        setNoteSuccessNotice("Note saved.");
                        await refreshAll(targetCid, { preserveNullSelection: true });
                      },
                    });
                  }}
                  className="space-y-2.5 rounded-md border border-slate-800 bg-[#06090E] p-3"
                >
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                    <Input
                      aria-label="Note title"
                      placeholder="Note title *"
                      value={noteDraft.title}
                      disabled={busyEvidenceKey === `create-note:${challengeId}`}
                      onChange={(e) => {
                        setNoteDraft((prev) => ({ ...prev, title: e.target.value }));
                        if (noteFormError) setNoteFormError(null);
                      }}
                      className="md:col-span-3"
                      required
                    />
                    <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-2.5 py-1.5 text-xs text-slate-300">
                      <input
                        type="checkbox"
                        checked={noteDraft.pinned}
                        disabled={busyEvidenceKey === `create-note:${challengeId}`}
                        onChange={(e) =>
                          setNoteDraft((prev) => ({ ...prev, pinned: e.target.checked }))
                        }
                        className="accent-cyan-400"
                      />
                      Pin note
                    </label>
                  </div>
                  <textarea
                    rows={3}
                    placeholder="Markdown investigation scratchpad (code blocks, lists, hypotheses; flags scrubbed server-side)..."
                    value={noteDraft.contentMarkdown}
                    disabled={busyEvidenceKey === `create-note:${challengeId}`}
                    onChange={(e) => {
                      setNoteDraft((prev) => ({ ...prev, contentMarkdown: e.target.value }));
                      if (noteFormError) setNoteFormError(null);
                    }}
                    className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 font-mono text-xs text-slate-100"
                  />
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={busyEvidenceKey === `create-note:${challengeId}`}
                      className="text-xs"
                    >
                      {busyEvidenceKey === `create-note:${challengeId}`
                        ? "Saving..."
                        : "Save Note"}
                    </Button>
                  </div>
                </form>

                {notes.length === 0 ? (
                  <EmptyState
                    icon={<FileText className="h-5 w-5" />}
                    title="No investigation notes yet"
                    description="Keep working notes, offsets, cipher observations, and scratchpad Markdown pinned here."
                  />
                ) : (
                  notes.map((n) => {
                    const isEditing = editingNoteId === n.id;
                    const isConfirmingDelete = confirmDeleteNoteId === n.id;
                    const savingNote = busyEvidenceKey === `edit-note:${challengeId}:${n.id}`;
                    const pinningNote = busyEvidenceKey === `pin-note:${challengeId}:${n.id}`;
                    const deletingNote = busyEvidenceKey === `delete-note:${challengeId}:${n.id}`;

                    return (
                      <div
                        key={n.id}
                        className={`space-y-2.5 rounded-md border p-3 text-xs ${
                          n.pinned
                            ? "border-cyan-400/35 bg-[#09111B]"
                            : "border-slate-800 bg-[#06090E]"
                        }`}
                      >
                        {isEditing ? (
                          <form
                            noValidate
                            onSubmit={(ev) => {
                              ev.preventDefault();
                              const targetCid = challengeId;
                              const validated = validateNoteFormDraft(editingNoteDraft);
                              if (!validated.ok) {
                                setEditingNoteError(validated.error);
                                return;
                              }
                              const op = trackerRef.current.beginChallengeOp(targetCid);
                              void executeScopedFindingMutation({
                                lockKey: `edit-note:${targetCid}:${n.id}`,
                                guard: editGuardRef.current,
                                isCurrentScope: () =>
                                  op.isCurrent() && activeChallengeIdRef.current === targetCid,
                                mutateApi: () => api.updateNote(targetCid, n.id, validated.payload),
                                fallbackError: "Failed to update note",
                                onBusyKeyChange: setBusyEvidenceKey,
                                onErrorChange: setEditingNoteError,
                                onSuccess: (updated) => {
                                  setNotes((prev) => mergeNoteIntoList(prev, updated, targetCid));
                                  setEditingNoteId(null);
                                  setEditingNoteError(null);
                                  setNoteSuccessNotice("Note updated.");
                                },
                              });
                            }}
                            className="space-y-2.5"
                          >
                            {editingNoteError ? (
                              <div
                                role="alert"
                                className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300"
                              >
                                {editingNoteError}
                              </div>
                            ) : null}
                            <div className="grid grid-cols-1 gap-2 md:grid-cols-4">
                              <Input
                                aria-label="Edit note title"
                                value={editingNoteDraft.title}
                                disabled={savingNote}
                                onChange={(e) => {
                                  setEditingNoteDraft((prev) => ({
                                    ...prev,
                                    title: e.target.value,
                                  }));
                                  if (editingNoteError) setEditingNoteError(null);
                                }}
                                className="md:col-span-3"
                                required
                              />
                              <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-2.5 py-1.5 text-xs text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={editingNoteDraft.pinned}
                                  disabled={savingNote}
                                  onChange={(e) =>
                                    setEditingNoteDraft((prev) => ({
                                      ...prev,
                                      pinned: e.target.checked,
                                    }))
                                  }
                                  className="accent-cyan-400"
                                />
                                Pinned
                              </label>
                            </div>
                            <textarea
                              aria-label="Edit note markdown"
                              rows={4}
                              value={editingNoteDraft.contentMarkdown}
                              disabled={savingNote}
                              onChange={(e) => {
                                setEditingNoteDraft((prev) => ({
                                  ...prev,
                                  contentMarkdown: e.target.value,
                                }));
                                if (editingNoteError) setEditingNoteError(null);
                              }}
                              className="w-full rounded-md border border-slate-700/80 bg-[#0D131C] px-3 py-2 font-mono text-xs text-slate-100"
                            />
                            <div className="flex justify-end gap-2">
                              <Button
                                type="button"
                                variant="ghost"
                                disabled={savingNote}
                                onClick={() => {
                                  setEditingNoteId(null);
                                  setEditingNoteError(null);
                                }}
                                className="px-2.5 py-1 text-xs"
                              >
                                Cancel
                              </Button>
                              <Button
                                type="submit"
                                variant="primary"
                                disabled={savingNote}
                                className="px-2.5 py-1 text-xs"
                              >
                                {savingNote ? "Saving..." : "Save Note"}
                              </Button>
                            </div>
                          </form>
                        ) : (
                          <>
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-semibold text-slate-100">{n.title}</span>
                                  {n.pinned ? <Badge tone="cyan">PINNED</Badge> : null}
                                </div>
                                <div className="text-[10px] text-slate-500">
                                  Updated {new Date(n.updated_at).toLocaleString()} • Challenge:{" "}
                                  {challenge.title}
                                </div>
                              </div>

                              <div className="flex items-center gap-1.5">
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={pinningNote || deletingNote}
                                  onClick={() => {
                                    const targetCid = challengeId;
                                    const nextPinned = !n.pinned;
                                    const op = trackerRef.current.beginChallengeOp(targetCid);
                                    void executeScopedFindingMutation({
                                      lockKey: `pin-note:${targetCid}:${n.id}`,
                                      guard: editGuardRef.current,
                                      isCurrentScope: () =>
                                        op.isCurrent() &&
                                        activeChallengeIdRef.current === targetCid,
                                      mutateApi: () =>
                                        api.updateNote(targetCid, n.id, { pinned: nextPinned }),
                                      fallbackError: "Failed to update pin state",
                                      onBusyKeyChange: setBusyEvidenceKey,
                                      onErrorChange: setNoteFormError,
                                      onSuccess: (updated) => {
                                        setNotes((prev) =>
                                          mergeNoteIntoList(prev, updated, targetCid),
                                        );
                                        setNoteSuccessNotice(
                                          updated.pinned ? "Note pinned." : "Note unpinned.",
                                        );
                                      },
                                    });
                                  }}
                                  className="px-2 py-0.5 text-[11px]"
                                >
                                  <Pin className="h-3 w-3" />
                                  {pinningNote ? "Updating..." : n.pinned ? "Unpin" : "Pin"}
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={pinningNote || deletingNote}
                                  onClick={() => {
                                    setConfirmDeleteNoteId(null);
                                    setEditingNoteId(n.id);
                                    setEditingNoteDraft(buildNoteDraftFromModel(n));
                                    setEditingNoteError(null);
                                    setNoteSuccessNotice(null);
                                  }}
                                  className="px-2 py-0.5 text-[11px]"
                                >
                                  <Pencil className="h-3 w-3" />
                                  Edit
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  disabled={pinningNote || deletingNote}
                                  onClick={() =>
                                    setConfirmDeleteNoteId((prev) => (prev === n.id ? null : n.id))
                                  }
                                  className="px-2 py-0.5 text-[11px] text-rose-300 hover:text-rose-200"
                                >
                                  <Trash2 className="h-3 w-3" />
                                  {deletingNote ? "Deleting..." : "Delete"}
                                </Button>
                              </div>
                            </div>

                            {n.content_markdown ? (
                              <pre className="whitespace-pre-wrap break-words font-sans text-xs text-slate-300">
                                {toSafePlainTextDisplay(n.content_markdown)}
                              </pre>
                            ) : null}

                            {isConfirmingDelete ? (
                              <div className="space-y-2 rounded-md border border-rose-500/30 bg-rose-950/20 p-2.5 text-[11px]">
                                <div className="font-semibold text-rose-200">
                                  Delete note{" "}
                                  <span className="font-mono text-slate-100">
                                    &quot;{n.title}&quot;
                                  </span>
                                  ?
                                </div>
                                <p className="text-slate-400">
                                  Only this note will be deleted; findings, artifacts, jobs, and
                                  vaulted flags will not be affected.
                                </p>
                                <div className="flex justify-end gap-2">
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    disabled={deletingNote}
                                    onClick={() => setConfirmDeleteNoteId(null)}
                                    className="px-2 py-0.5 text-[11px]"
                                  >
                                    Cancel
                                  </Button>
                                  <Button
                                    type="button"
                                    variant="danger"
                                    disabled={deletingNote}
                                    onClick={() => {
                                      const targetCid = challengeId;
                                      const op = trackerRef.current.beginChallengeOp(targetCid);
                                      void executeScopedFindingMutation({
                                        lockKey: `delete-note:${targetCid}:${n.id}`,
                                        guard: editGuardRef.current,
                                        isCurrentScope: () =>
                                          op.isCurrent() &&
                                          activeChallengeIdRef.current === targetCid,
                                        mutateApi: () => api.deleteNote(targetCid, n.id),
                                        fallbackError: "Failed to delete note",
                                        onBusyKeyChange: setBusyEvidenceKey,
                                        onErrorChange: setNoteFormError,
                                        onSuccess: async () => {
                                          setConfirmDeleteNoteId(null);
                                          setNotes((prev) => prev.filter((item) => item.id !== n.id));
                                          setNoteSuccessNotice("Note deleted.");
                                          await refreshAll(targetCid, {
                                            preserveNullSelection: true,
                                          });
                                        },
                                      });
                                    }}
                                    className="px-2.5 py-0.5 text-[11px]"
                                  >
                                    {deletingNote ? "Deleting..." : "Confirm Delete"}
                                  </Button>
                                </div>
                              </div>
                            ) : null}
                          </>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          ) : null}

          {tab === "writeup" ? (
            <div className="space-y-4">
              {(() => {
                const writeupDirty = isWriteupDraftDirty(
                  {
                    title: writeupTitle,
                    contentMarkdown: writeupBody,
                    lessonsLearned,
                  },
                  persistedWriteup,
                  challenge.title,
                );
                const writeupBusy = writeupOpStatus !== "idle";

                const extractWriteupErr = (err: unknown, fallback: string) =>
                  err instanceof ApiClientError ? err.message : fallback;

                return (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#06090E] px-3 py-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-200">Solution Writeup</span>
                        {persistedWriteup?.persisted && persistedWriteup.version !== null ? (
                          <Badge tone="cyan">v{persistedWriteup.version}</Badge>
                        ) : (
                          <Badge tone="neutral">Not saved yet</Badge>
                        )}
                        {writeupDirty ? (
                          <Badge tone="warn">Unsaved changes</Badge>
                        ) : persistedWriteup?.persisted ? (
                          <Badge tone="success">Saved</Badge>
                        ) : null}
                        {writeupOpStatus === "saving" ? (
                          <Badge tone="cyan">Saving writeup...</Badge>
                        ) : writeupOpStatus === "exporting" ? (
                          <Badge tone="cyan">Exporting Markdown...</Badge>
                        ) : null}
                      </div>
                      {persistedWriteup?.updatedAt ? (
                        <span className="font-mono text-[11px] text-slate-500">
                          Last saved {new Date(persistedWriteup.updatedAt).toLocaleString()}
                        </span>
                      ) : null}
                    </div>

                    <div
                      role="note"
                      className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200"
                    >
                      <span className="font-semibold text-amber-100">
                        Plaintext Database Storage Disclosure:
                      </span>{" "}
                      Saved writeup fields (title, narrative Markdown, and lessons learned) are
                      stored{" "}
                      <strong className="font-semibold text-amber-100">
                        unredacted in plaintext in the database
                      </strong>{" "}
                      (accessible only to the challenge owner and platform administrators over{" "}
                      <code className="font-mono">Cache-Control: no-store</code> responses, unlike
                      auto-scrubbed Findings/Notes and MultiFernet-encrypted Flag Vault entries).
                      Default Markdown exports still redact default and custom flags unless
                      explicitly opted in for a single export.
                    </div>

                    {writeupError ? (
                      <div
                        role="alert"
                        className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                      >
                        {writeupError}
                      </div>
                    ) : null}

                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const op = trackerRef.current.beginChallengeOp(challengeId);
                        void executeWriteupSaveFlow({
                          challengeId,
                          challengeTitle: challenge.title,
                          draft: {
                            title: writeupTitle,
                            contentMarkdown: writeupBody,
                            lessonsLearned,
                            includeFlag: includeFlagExport,
                          },
                          guard: writeupGuardRef.current,
                          deps: {
                            upsertWriteup: api.upsertWriteup,
                            extractErrorMessage: extractWriteupErr,
                          },
                          callbacks: {
                            isCurrent: () => op.isCurrent(),
                            onStatusChange: setWriteupOpStatus,
                            onErrorChange: setWriteupError,
                            onSaved: (saved, nextBaseline) => {
                              setPersistedWriteupState({
                                challengeId,
                                data: nextBaseline,
                              });
                              setWriteupTitle(saved.title);
                              setWriteupBody(saved.content_markdown);
                              setLessonsLearned(saved.lessons_learned);
                              setIncludeFlagExport(createInitialIncludeFlagOptIn());
                              writeupHydratedChallengeRef.current = challengeId;
                              void refreshAll(challengeId);
                            },
                          },
                        });
                      }}
                      className="space-y-3"
                    >
                      <Input
                        placeholder="Writeup title"
                        value={writeupTitle}
                        disabled={writeupBusy}
                        onChange={(e) => {
                          setWriteupTitle(e.target.value);
                          if (writeupError) setWriteupError(null);
                        }}
                      />
                      <textarea
                        rows={6}
                        placeholder="Final solution narrative (Markdown)..."
                        value={writeupBody}
                        disabled={writeupBusy}
                        onChange={(e) => {
                          setWriteupBody(e.target.value);
                          if (writeupError) setWriteupError(null);
                        }}
                        className="w-full rounded-md border border-slate-700/80 bg-[#06090E] p-3 font-mono text-xs text-slate-100 disabled:opacity-60"
                      />
                      <textarea
                        rows={2}
                        placeholder="Lessons learned..."
                        value={lessonsLearned}
                        disabled={writeupBusy}
                        onChange={(e) => {
                          setLessonsLearned(e.target.value);
                          if (writeupError) setWriteupError(null);
                        }}
                        className="w-full rounded-md border border-slate-700/80 bg-[#06090E] p-3 font-mono text-xs text-slate-100 disabled:opacity-60"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="flex items-center gap-2 text-xs text-slate-300">
                          <input
                            type="checkbox"
                            checked={includeFlagExport}
                            disabled={writeupBusy}
                            onChange={(e) => setIncludeFlagExport(e.target.checked)}
                            className="accent-cyan-400"
                          />
                          <span>Include confirmed flag in this export only (one-time opt-in)</span>
                          {includeFlagExport ? (
                            <Badge tone="warn">PLAINTEXT FLAG WILL EXPORT</Badge>
                          ) : null}
                        </label>
                        <div className="flex items-center gap-2">
                          <Button type="submit" variant="secondary" disabled={writeupBusy}>
                            {writeupOpStatus === "saving" ? "Saving..." : "Save Writeup"}
                          </Button>
                          <Button
                            type="button"
                            variant="primary"
                            disabled={writeupBusy}
                            onClick={() => {
                              const op = trackerRef.current.beginChallengeOp(challengeId);
                              void executeWriteupExportFlow({
                                challengeId,
                                challengeTitle: challenge.title,
                                draft: {
                                  title: writeupTitle,
                                  contentMarkdown: writeupBody,
                                  lessonsLearned,
                                  includeFlag: includeFlagExport,
                                },
                                baseline: persistedWriteup,
                                guard: writeupGuardRef.current,
                                deps: {
                                  upsertWriteup: api.upsertWriteup,
                                  exportChallengeReport: api.exportChallengeReport,
                                  extractErrorMessage: extractWriteupErr,
                                },
                                callbacks: {
                                  isCurrent: () => op.isCurrent(),
                                  onStatusChange: setWriteupOpStatus,
                                  onErrorChange: setWriteupError,
                                  onSaved: (saved, nextBaseline) => {
                                    setPersistedWriteupState({
                                      challengeId,
                                      data: nextBaseline,
                                    });
                                    setWriteupTitle(saved.title);
                                    setWriteupBody(saved.content_markdown);
                                    setLessonsLearned(saved.lessons_learned);
                                    writeupHydratedChallengeRef.current = challengeId;
                                    void refreshAll(challengeId);
                                  },
                                  onExported: (report) => {
                                    setExportedReportState({ challengeId, data: report });
                                  },
                                  onDownload: triggerMarkdownFileDownload,
                                  onResetIncludeFlag: () =>
                                    setIncludeFlagExport(createInitialIncludeFlagOptIn()),
                                },
                              });
                            }}
                          >
                            <FileText className="h-3.5 w-3.5" />
                            {writeupOpStatus === "saving"
                              ? "Saving..."
                              : writeupOpStatus === "exporting"
                                ? "Exporting..."
                                : writeupDirty
                                  ? "Save & Export Markdown"
                                  : "Export Markdown"}
                          </Button>
                        </div>
                      </div>
                    </form>
                  </>
                );
              })()}

              {exportedReport ? (
                <div className="rounded-md border border-slate-800 bg-[#06090E]">
                  <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2 text-xs">
                    <span className="font-mono text-slate-300">{exportedReport.filename}</span>
                    <Button
                      variant="ghost"
                      className="px-2 py-1 text-xs"
                      onClick={() =>
                        triggerMarkdownFileDownload(exportedReport.filename, exportedReport.markdown)
                      }
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download .md
                    </Button>
                  </div>
                  <pre className="max-h-72 overflow-auto p-3 font-mono text-[11px] text-slate-200">
                    {toSafePlainTextDisplay(exportedReport.markdown)}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}

          {tab === "graph" ? (
            <InvestigationGraphPanel
              challengeId={challenge.id}
              archived={challenge.status === "archived"}
            />
          ) : null}

          {tab === "scripts" ? (
            <SafeScriptsPanel
              challengeId={challenge.id}
              files={files}
              archived={challenge.status === "archived"}
            />
          ) : null}

          {tab === "timeline" ? (
            <div className="space-y-2">
              {timeline.map((ev) => (
                <div
                  key={ev.id}
                  className="flex items-start justify-between gap-3 rounded-md border border-slate-800 bg-[#06090E] px-3 py-2 text-xs"
                >
                  <div>
                    <Badge tone="cyan" className="mr-2">
                      {ev.event_type}
                    </Badge>
                    <span className="text-slate-200">{ev.summary}</span>
                  </div>
                  <span className="flex shrink-0 items-center gap-1 font-mono text-[10px] text-slate-500">
                    <Clock className="h-3 w-3" />
                    {new Date(ev.created_at).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          ) : null}
        </Panel>
      </div>

      <OutputDock job={scopedActiveJob} />
    </div>
  );
}
