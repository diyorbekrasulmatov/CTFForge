import "./labs.css";
import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileCode2,
  FilePlus2,
  FileText,
  Flag,
  FolderOpen,
  Layers,
  Lock,
  Microscope,
  Play,
  Search,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type {
  Challenge,
  ChallengeFile,
  ForensicsArchiveResponse,
  ForensicsAudioResponse,
  ForensicsCarveResponse,
  ForensicsCatalogResponse,
  ForensicsHexResponse,
  ForensicsImageResponse,
  ForensicsOverviewResponse,
  ForensicsPcapResponse,
  ForensicsStringsResponse,
  JobItem,
} from "../../types/api";
import { OutputDock } from "../../components/OutputDock";
import {
  CHALLENGE_PICKER_PAGE_SIZE,
  buildChallengePickerQueryParams,
  deriveChallengePickerNotice,
  ensureSelectedChallengePresent,
  mergeChallengePickerPages,
} from "../challenges/challengePickerState";
import { Badge, Button, EmptyState, Input, Panel, RaisedPanel } from "../../components/ui/Primitives";
import { ToolParametersForm } from "../jobs/ToolParametersForm";
import {
  createInitialToolParamsDraftMap,
  resetSingleToolParamsDraft,
  validateAndBuildToolParams,
  type ToolParamFieldErrors,
  type ToolParamsDraftMap,
} from "../jobs/toolParamsState";
import {
  buildArchiveExtractPayload,
  getArchiveEntrySelectionKey,
  isArchiveEntrySelected,
  toggleArchiveEntryIndex,
} from "./forensicsArchiveState";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import { executeScopedArtifactDownload } from "../challenges/artifactLifecycleState";
import {
  ForensicsSlotTracker,
  buildForensicsManualFlagPayload,
  deriveForensicsArchivedControls,
  deriveForensicsBootstrapError,
  evaluateForensicsPollStep,
  executeForensicsSingleFlightSave,
  resolveForensicsPinnedChallenge,
} from "./forensicsLabState";

type ForensicsTab =
  | "triage"
  | "hex_strings"
  | "carving"
  | "archives"
  | "image"
  | "audio"
  | "pcap";

const JOB_POLL_INTERVAL_MS = 600;
const MAX_JOB_POLL_ATTEMPTS = 250;

export interface ScopedForensicsEvidence<T> {
  challengeId: string;
  fileId: string;
  filename: string;
  data: T;
}

export function unwrapScopedEvidence<T>(
  scoped: ScopedForensicsEvidence<T> | null,
  activeChallengeId: string,
  activeFileId: string,
): ScopedForensicsEvidence<T> | null {
  if (!scoped || !activeChallengeId || !activeFileId) {
    return null;
  }
  if (scoped.challengeId !== activeChallengeId || scoped.fileId !== activeFileId) {
    return null;
  }
  return scoped;
}

export function isActiveForensicsJobStatus(status: string): boolean {
  return status === "queued" || status === "running";
}

export function countHighEntropyBlocks(entropy: ForensicsOverviewResponse["entropy"]): number {
  return (entropy.blocks ?? []).filter((blk) => blk.entropy >= 7.2).length;
}

export function describeForensicsEntropy(entropy: ForensicsOverviewResponse["entropy"]): string {
  if (entropy.high_entropy) {
    return "High Entropy (≥7.2 bits/B)";
  }
  if (entropy.overall >= 5.0) {
    return "Moderate / Structured";
  }
  return "Low / Plaintext-like";
}

export function formatTriageFindingContent(overview: ForensicsOverviewResponse): string {
  const highBlocks = countHighEntropyBlocks(overview.entropy);
  const totalBlocks = overview.entropy.blocks.length;
  const mismatchDetail = overview.type_info.mismatch_reason
    ? ` (${overview.type_info.mismatch_reason})`
    : "";
  return [
    `MIME: ${overview.type_info.libmagic_mime}`,
    `Magic: ${overview.type_info.libmagic_description}`,
    `Mismatch: ${overview.type_info.extension_mismatch}${mismatchDetail}`,
    `Entropy: ${overview.entropy.overall} bits/B (${describeForensicsEntropy(overview.entropy)}, high-entropy blocks: ${highBlocks}/${totalBlocks})`,
    `Header: ${JSON.stringify(overview.structural_header)}`,
  ].join("\n");
}

interface OperationScopeContext {
  challengeId: string;
  fileId: string;
  filename: string;
  isCurrent: () => boolean;
}

function isSafePngDataUrl(url: string | null | undefined): url is string {
  return typeof url === "string" && url.startsWith("data:image/png;base64,");
}

export function ForensicsLabView({
  initialChallengeId = null,
  initialFileId = null,
  onOpenChallenge,
}: {
  initialChallengeId?: string | null;
  initialFileId?: string | null;
  onOpenChallenge?: (challengeId: string) => void;
}) {
  const [tab, setTab] = useState<ForensicsTab>("triage");
  const [catalog, setCatalog] = useState<ForensicsCatalogResponse | null>(null);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [challengesTotal, setChallengesTotal] = useState<number>(0);
  const [challengeSearch, setChallengeSearch] = useState<string>("");
  const [includeArchivedChallenges, setIncludeArchivedChallenges] = useState<boolean>(false);
  const [pinnedInitialChallenge, setPinnedInitialChallenge] = useState<Challenge | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [challengesError, setChallengesError] = useState<string | null>(null);
  const [challengesLoading, setChallengesLoading] = useState<boolean>(false);
  const [selectedChallengeId, setSelectedChallengeId] = useState<string>(initialChallengeId ?? "");
  const [challengeFiles, setChallengeFiles] = useState<ChallengeFile[]>([]);
  const [selectedFileId, setSelectedFileId] = useState<string>(initialFileId ?? "");

  const mountedRef = useRef<boolean>(true);
  const selectionEpochRef = useRef<number>(0);
  const challengeEpochRef = useRef<number>(0);
  const filesReqEpochRef = useRef<number>(0);
  const challengeListReqSeqRef = useRef<number>(0);
  const slotTrackerRef = useRef<ForensicsSlotTracker>(new ForensicsSlotTracker());
  const saveGuardRef = useRef<SingleFlightOperationGuard>(new SingleFlightOperationGuard());
  const downloadGuardRef = useRef<SingleFlightOperationGuard>(new SingleFlightOperationGuard());
  const selectedChallengeIdRef = useRef<string>(selectedChallengeId);
  selectedChallengeIdRef.current = selectedChallengeId;
  const selectedFileIdRef = useRef<string>(selectedFileId);
  selectedFileIdRef.current = selectedFileId;

  const [binwalkPollTimedOut, setBinwalkPollTimedOut] = useState<boolean>(false);
  const [tsharkPollTimedOut, setTsharkPollTimedOut] = useState<boolean>(false);
  const [binwalkPollNonce, setBinwalkPollNonce] = useState<number>(0);
  const [tsharkPollNonce, setTsharkPollNonce] = useState<number>(0);

  const [busy, setBusy] = useState<boolean>(false);
  const [uploading, setUploading] = useState<boolean>(false);
  const [busySaveKey, setBusySaveKey] = useState<string | null>(null);
  const [busyDownloadKey, setBusyDownloadKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [vaultedMaskedFlags, setVaultedMaskedFlags] = useState<string[]>([]);
  const [manualFlagInput, setManualFlagInput] = useState<string>("");

  // Tab 1: Triage & Metadata
  const [runExiftool, setRunExiftool] = useState<boolean>(true);
  const [overviewState, setOverviewState] =
    useState<ScopedForensicsEvidence<ForensicsOverviewResponse> | null>(null);

  // Tab 2: Hex & Strings
  const [hexOffset, setHexOffset] = useState<number>(0);
  const [hexLimit, setHexLimit] = useState<number>(512);
  const [hexState, setHexState] =
    useState<ScopedForensicsEvidence<ForensicsHexResponse> | null>(null);
  const [strMinLen, setStrMinLen] = useState<number>(4);
  const [strEncoding, setStrEncoding] = useState<"ascii" | "utf16le" | "utf16be" | "both">("both");
  const [strQuery, setStrQuery] = useState<string>("");
  const [strOffsetStart, setStrOffsetStart] = useState<number>(0);
  const [strState, setStrState] =
    useState<ScopedForensicsEvidence<ForensicsStringsResponse> | null>(null);

  // Tab 3: Carving & Binwalk
  const [carveScanState, setCarveScanState] =
    useState<ScopedForensicsEvidence<ForensicsCarveResponse> | null>(null);
  const [carveSliceState, setCarveSliceState] =
    useState<ScopedForensicsEvidence<ForensicsCarveResponse> | null>(null);
  const [carveOffset, setCarveOffset] = useState<number>(0);
  const [carveLength, setCarveLength] = useState<number>(1024);
  const [carveLabel, setCarveLabel] = useState<string>("carved_slice.bin");
  const [binwalkJobState, setBinwalkJobState] =
    useState<ScopedForensicsEvidence<JobItem> | null>(null);

  // Tab 4: Controlled Archives
  const [archiveInspectState, setArchiveInspectState] =
    useState<ScopedForensicsEvidence<ForensicsArchiveResponse> | null>(null);
  const [archiveExtractState, setArchiveExtractState] =
    useState<ScopedForensicsEvidence<ForensicsArchiveResponse> | null>(null);
  const [selectedArchiveIndices, setSelectedArchiveIndices] = useState<number[]>([]);
  const [archiveMaxFiles, setArchiveMaxFiles] = useState<number>(16);

  // Tab 5: Image Stego & PNG Repair
  const [imgMode, setImgMode] = useState<
    "png_chunks" | "ihdr_repair" | "bit_plane" | "lsb_extract" | "palette" | "gif_frames"
  >("png_chunks");
  const [imgChannel, setImgChannel] = useState<"R" | "G" | "B" | "A" | "gray">("R");
  const [imgLsbChannels, setImgLsbChannels] = useState<"R" | "G" | "B" | "RGB" | "RGBA" | "BGR">("RGB");
  const [imgBitPlane, setImgBitPlane] = useState<number>(0);
  const [imgBitOrder, setImgBitOrder] = useState<"msb_first" | "lsb_first">("msb_first");
  const [imgPixelOrder, setImgPixelOrder] = useState<"row_major" | "column_major">("row_major");
  const [imgMaxBytes, setImgMaxBytes] = useState<number>(4096);
  const [imgMaxFrames, setImgMaxFrames] = useState<number>(16);
  const [imgState, setImgState] =
    useState<ScopedForensicsEvidence<ForensicsImageResponse> | null>(null);

  // Tab 6: Audio Stego
  const [audChannel, setAudChannel] = useState<number>(0);
  const [audStartSec, setAudStartSec] = useState<number>(0);
  const [audDurationSec, setAudDurationSec] = useState<number>(15);
  const [audNperseg, setAudNperseg] = useState<256 | 512 | 1024 | 2048>(512);
  const [audColormap, setAudColormap] = useState<"viridis" | "magma" | "grayscale">("viridis");
  const [audBitPlane, setAudBitPlane] = useState<number>(0);
  const [audBitOrder, setAudBitOrder] = useState<"msb_first" | "lsb_first">("msb_first");
  const [audMaxBytes, setAudMaxBytes] = useState<number>(4096);
  const [audInspectState, setAudInspectState] =
    useState<ScopedForensicsEvidence<ForensicsAudioResponse> | null>(null);
  const [audSpecState, setAudSpecState] =
    useState<ScopedForensicsEvidence<ForensicsAudioResponse> | null>(null);
  const [audLsbState, setAudLsbState] =
    useState<ScopedForensicsEvidence<ForensicsAudioResponse> | null>(null);

  // Tab 7: Network (PCAP) & TShark
  const [pcapMaxPackets, setPcapMaxPackets] = useState<number>(5000);
  const [pcapStreamIdx, setPcapStreamIdx] = useState<number>(0);
  const [pcapDirection, setPcapDirection] = useState<"both" | "client_to_server" | "server_to_client">("both");
  const [pcapSummaryState, setPcapSummaryState] =
    useState<ScopedForensicsEvidence<ForensicsPcapResponse> | null>(null);
  const [pcapStreamState, setPcapStreamState] =
    useState<ScopedForensicsEvidence<ForensicsPcapResponse> | null>(null);
  const [forensicsToolDrafts, setForensicsToolDrafts] = useState<ToolParamsDraftMap>(() =>
    createInitialToolParamsDraftMap(),
  );
  const [forensicsToolErrors, setForensicsToolErrors] = useState<ToolParamFieldErrors>({});
  const [tsharkJobState, setTsharkJobState] =
    useState<ScopedForensicsEvidence<JobItem> | null>(null);

  const resetArtifactScopedState = useCallback(() => {
    setOverviewState(null);
    setHexState(null);
    setHexOffset(0);
    setStrState(null);
    setStrOffsetStart(0);
    setCarveScanState(null);
    setCarveSliceState(null);
    setCarveOffset(0);
    setCarveLength(1024);
    setCarveLabel("carved_slice.bin");
    setBinwalkJobState(null);
    setArchiveInspectState(null);
    setArchiveExtractState(null);
    setSelectedArchiveIndices([]);
    setImgState(null);
    setAudInspectState(null);
    setAudSpecState(null);
    setAudLsbState(null);
    setPcapSummaryState(null);
    setPcapStreamState(null);
    setPcapStreamIdx(0);
    setTsharkJobState(null);
    setBinwalkPollTimedOut(false);
    setTsharkPollTimedOut(false);
    slotTrackerRef.current.invalidateAll();
    saveGuardRef.current.reset();
    downloadGuardRef.current.reset();
    setBusy(false);
    setBusySaveKey(null);
    setBusyDownloadKey(null);
    setError(null);
    setNotice(null);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      selectionEpochRef.current += 1;
      challengeEpochRef.current += 1;
      filesReqEpochRef.current += 1;
      slotTrackerRef.current.invalidateAll();
      saveGuardRef.current.reset();
      downloadGuardRef.current.reset();
    };
  }, []);

  useEffect(() => {
    challengeEpochRef.current += 1;
    setVaultedMaskedFlags([]);
    setManualFlagInput("");
  }, [selectedChallengeId]);

  useEffect(() => {
    selectionEpochRef.current += 1;
    resetArtifactScopedState();
  }, [selectedChallengeId, selectedFileId, resetArtifactScopedState]);

  const loadForensicsChallenges = useCallback(
    async (options: { query: string; includeArchived: boolean; append: boolean; offset: number }) => {
      const reqId = ++challengeListReqSeqRef.current;
      setChallengesLoading(true);
      try {
        const chRes = await api.listChallenges(
          buildChallengePickerQueryParams({
            query: options.query,
            includeArchived: options.includeArchived,
            limit: CHALLENGE_PICKER_PAGE_SIZE,
            offset: options.offset,
          }),
        );
        if (!mountedRef.current || reqId !== challengeListReqSeqRef.current) {
          return;
        }
        setChallengesTotal(chRes.meta.total);
        setChallenges((prev) =>
          options.append ? mergeChallengePickerPages(prev, chRes.items) : chRes.items,
        );
        setChallengesError(null);
        if (!selectedChallengeIdRef.current && !options.append && chRes.items[0]) {
          setSelectedChallengeId((prev) => prev || chRes.items[0]!.id);
        }
      } catch (err) {
        if (mountedRef.current && reqId === challengeListReqSeqRef.current) {
          setChallengesError(
            err instanceof ApiClientError ? err.message : "Failed to load challenges",
          );
        }
      } finally {
        if (mountedRef.current && reqId === challengeListReqSeqRef.current) {
          setChallengesLoading(false);
        }
      }
    },
    [],
  );

  const loadForensicsCatalog = useCallback(async () => {
    try {
      const cat = await api.forensicsCatalog();
      if (!mountedRef.current) return;
      setCatalog(cat);
      setCatalogError(null);
    } catch (err) {
      if (mountedRef.current) {
        setCatalogError(
          err instanceof ApiClientError ? err.message : "Failed to load Forensics Lab catalog",
        );
      }
    }
  }, []);

  const loadForensicsBootstrap = useCallback(async () => {
    setCatalogError(null);
    setChallengesError(null);
    await Promise.all([
      loadForensicsCatalog(),
      loadForensicsChallenges({
        query: challengeSearch,
        includeArchived: includeArchivedChallenges,
        append: false,
        offset: 0,
      }),
    ]);
  }, [challengeSearch, includeArchivedChallenges, loadForensicsCatalog, loadForensicsChallenges]);

  // Mount-only catalog bootstrap strictly separated from challengeSearch/includeArchivedChallenges
  // so typing in challenge search never refetches /forensics/catalog or clobbers pinnedInitialChallenge
  // (POST-R6-AUDIT-07 / QA-H-05).
  useEffect(() => {
    void loadForensicsCatalog();
  }, [loadForensicsCatalog]);

  useEffect(() => {
    void loadForensicsChallenges({
      query: challengeSearch,
      includeArchived: includeArchivedChallenges,
      append: false,
      offset: 0,
    });
  }, [challengeSearch, includeArchivedChallenges, loadForensicsChallenges]);

  useEffect(() => {
    if (initialChallengeId) {
      setSelectedChallengeId(initialChallengeId);
    }
    if (initialFileId) {
      setSelectedFileId(initialFileId);
    }
  }, [initialChallengeId, initialFileId]);

  const loadFilesForChallenge = useCallback(async (cid: string, preferredFileId?: string) => {
    const reqEpoch = ++filesReqEpochRef.current;
    const chEpoch = challengeEpochRef.current;
    if (!cid) {
      setChallengeFiles([]);
      setSelectedFileId("");
      return;
    }
    try {
      const res = await api.listFiles(cid);
      if (
        !mountedRef.current ||
        filesReqEpochRef.current !== reqEpoch ||
        challengeEpochRef.current !== chEpoch
      ) {
        return;
      }
      setChallengeFiles(res.items);
      if (preferredFileId && res.items.some((f) => f.id === preferredFileId)) {
        setSelectedFileId(preferredFileId);
        return;
      }
      const currentFid = selectedFileIdRef.current;
      const first = res.items[0];
      if (first && !res.items.some((f) => f.id === currentFid)) {
        setSelectedFileId(first.id);
      } else if (!first) {
        setSelectedFileId("");
      }
    } catch {
      if (mountedRef.current && filesReqEpochRef.current === reqEpoch) {
        setChallengeFiles([]);
        setSelectedFileId("");
      }
    }
  }, []);

  useEffect(() => {
    void loadFilesForChallenge(selectedChallengeId);
  }, [selectedChallengeId, loadFilesForChallenge]);

  useEffect(() => {
    if (!selectedChallengeId) {
      setPinnedInitialChallenge(null);
      return;
    }
    const inLoadedPage = challenges.find((ch) => ch.id === selectedChallengeId);
    if (inLoadedPage) {
      setPinnedInitialChallenge(inLoadedPage);
      return;
    }
    let cancelled = false;
    void api
      .getChallenge(selectedChallengeId)
      .then((ch) => {
        if (!cancelled && mountedRef.current && selectedChallengeIdRef.current === ch.id) {
          setPinnedInitialChallenge(ch);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [selectedChallengeId, challenges]);

  function recordMaskedFlagsForChallenge(targetChallengeId: string, masked?: string[]) {
    if (!masked || masked.length === 0) return;
    if (!mountedRef.current || targetChallengeId !== selectedChallengeId) return;
    setVaultedMaskedFlags((prev) => {
      const next = [...prev];
      for (const m of masked) {
        if (m && !next.includes(m)) next.push(m);
      }
      return next;
    });
  }

  async function runOperation(
    fn: (ctx: OperationScopeContext) => Promise<void>,
    slot?: { name: string; seq: number },
  ) {
    const targetFile = challengeFiles.find((f) => f.id === selectedFileId) ?? null;
    if (!selectedChallengeId || !targetFile) {
      setError("Select a challenge and uploaded artifact first.");
      return;
    }
    const opEpoch = selectionEpochRef.current;
    const isStillCurrent = () =>
      mountedRef.current &&
      selectionEpochRef.current === opEpoch &&
      (!slot || slotTrackerRef.current.isCurrent(slot.name, slot.seq));
    const ctx: OperationScopeContext = {
      challengeId: selectedChallengeId,
      fileId: targetFile.id,
      filename: targetFile.original_filename,
      isCurrent: isStillCurrent,
    };
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn(ctx);
    } catch (err) {
      if (!isStillCurrent()) {
        return;
      }
      setError(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : "Forensics operation failed",
      );
    } finally {
      if (isStillCurrent()) {
        setBusy(false);
      }
    }
  }

  async function handleUploadArtifact(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    const targetChallengeId = selectedChallengeId;
    const uploadChEpoch = challengeEpochRef.current;
    const currentCh = ensureSelectedChallengePresent(challenges, pinnedInitialChallenge).find(
      (ch) => ch.id === targetChallengeId,
    );
    if (!deriveForensicsArchivedControls(currentCh?.status).canUploadArtifact) {
      e.target.value = "";
      return;
    }
    if (!file || !targetChallengeId) return;
    setUploading(true);
    setError(null);
    try {
      const created = await api.uploadFile(targetChallengeId, file);
      if (!mountedRef.current || challengeEpochRef.current !== uploadChEpoch) {
        return;
      }
      await loadFilesForChallenge(targetChallengeId, created.id);
      if (mountedRef.current && challengeEpochRef.current === uploadChEpoch) {
        setNotice(`Uploaded '${created.original_filename}' (${created.size_bytes} B) into bound challenge.`);
      }
    } catch (err) {
      if (mountedRef.current && challengeEpochRef.current === uploadChEpoch) {
        setError(err instanceof ApiClientError ? err.message : "Upload failed");
      }
    } finally {
      if (mountedRef.current) {
        setUploading(false);
      }
      e.target.value = "";
    }
  }

  async function handleDownloadArtifact(fileId: string, filename: string) {
    const targetChallengeId = selectedChallengeId;
    if (!targetChallengeId || !fileId) return;
    const downloadEpoch = challengeEpochRef.current;
    await executeScopedArtifactDownload({
      lockKey: `download:${targetChallengeId}:${fileId}`,
      fallbackFilename: filename,
      guard: downloadGuardRef.current,
      isCurrentScope: () =>
        mountedRef.current &&
        challengeEpochRef.current === downloadEpoch &&
        selectedChallengeIdRef.current === targetChallengeId,
      downloadApi: () => api.downloadChallengeFile(targetChallengeId, fileId, filename),
      onBusyKeyChange: setBusyDownloadKey,
      onErrorChange: setError,
    });
  }

  async function handleSaveFlagCandidate(e: FormEvent) {
    e.preventDefault();
    const targetChallengeId = selectedChallengeId;
    const saveChEpoch = challengeEpochRef.current;
    const payload = buildForensicsManualFlagPayload(manualFlagInput);
    if (!targetChallengeId || !payload) return;
    await executeForensicsSingleFlightSave({
      lockKey: `save-flag:${targetChallengeId}`,
      guard: saveGuardRef.current,
      isCurrentScope: () =>
        mountedRef.current &&
        challengeEpochRef.current === saveChEpoch &&
        selectedChallengeIdRef.current === targetChallengeId,
      saveApi: () => api.createFlag(targetChallengeId, payload),
      fallbackError: "Failed to save flag candidate",
      onBusyKeyChange: setBusySaveKey,
      onErrorChange: setError,
      onSuccess: (saved) => {
        setManualFlagInput("");
        recordMaskedFlagsForChallenge(targetChallengeId, [saved.value_masked]);
        setNotice(`Saved encrypted flag candidate (${saved.value_masked}) via MultiFernet vault.`);
      },
    });
  }

  async function saveForensicsFinding(
    source: { challengeId: string; fileId: string; filename: string },
    title: string,
    content: string,
    confidence: "confirmed" | "hypothesis" | "info" = "confirmed",
  ) {
    if (!source.challengeId || !source.fileId) {
      setError("Select a challenge and artifact first to record a finding.");
      return;
    }
    if (source.challengeId !== selectedChallengeId || source.fileId !== selectedFileId) {
      setError("Active challenge or artifact changed; re-run inspection before saving a finding.");
      return;
    }
    const saveEpoch = selectionEpochRef.current;
    await executeForensicsSingleFlightSave({
      lockKey: `save-finding:${source.challengeId}:${source.fileId}`,
      guard: saveGuardRef.current,
      isCurrentScope: () =>
        mountedRef.current &&
        selectionEpochRef.current === saveEpoch &&
        selectedChallengeIdRef.current === source.challengeId &&
        selectedFileIdRef.current === source.fileId,
      saveApi: () =>
        api.createFinding(source.challengeId, {
          title: title.slice(0, 190),
          category: "forensics",
          severity: "info",
          confidence,
          content,
          file_id: source.fileId,
        }),
      fallbackError: "Failed to save finding",
      onBusyKeyChange: setBusySaveKey,
      onErrorChange: setError,
      onSuccess: () => {
        setNotice("Recorded sanitized Forensics Lab evidence as a Challenge Finding.");
      },
    });
  }

  async function saveForensicsNote(
    source: { challengeId: string; fileId: string; filename: string },
    title: string,
    contentMarkdown: string,
  ) {
    if (!source.challengeId || !source.fileId) {
      setError("Select a challenge and artifact first to record a note.");
      return;
    }
    if (source.challengeId !== selectedChallengeId || source.fileId !== selectedFileId) {
      setError("Active challenge or artifact changed; re-run inspection before saving a note.");
      return;
    }
    const saveEpoch = selectionEpochRef.current;
    await executeForensicsSingleFlightSave({
      lockKey: `save-note:${source.challengeId}:${source.fileId}`,
      guard: saveGuardRef.current,
      isCurrentScope: () =>
        mountedRef.current &&
        selectionEpochRef.current === saveEpoch &&
        selectedChallengeIdRef.current === source.challengeId &&
        selectedFileIdRef.current === source.fileId,
      saveApi: () =>
        api.createNote(source.challengeId, {
          title: title.slice(0, 190),
          content_markdown: contentMarkdown,
        }),
      fallbackError: "Failed to save note",
      onBusyKeyChange: setBusySaveKey,
      onErrorChange: setError,
      onSuccess: () => {
        setNotice("Recorded sanitized Forensics Lab evidence as a Challenge Note.");
      },
    });
  }

  const bootstrapError = deriveForensicsBootstrapError(catalogError, challengesError);
  const effectivePinnedChallenge = resolveForensicsPinnedChallenge({
    selectedChallengeId,
    loadedChallenges: challenges,
    fetchedChallenge: pinnedInitialChallenge,
  });
  const allChallengeOptions = ensureSelectedChallengePresent(challenges, effectivePinnedChallenge);
  const selectedChallenge =
    allChallengeOptions.find((ch) => ch.id === selectedChallengeId) ?? null;
  const forensicsArchived = deriveForensicsArchivedControls(selectedChallenge?.status);
  const selectedFile = challengeFiles.find((f) => f.id === selectedFileId) ?? null;

  const activeOverview = unwrapScopedEvidence(overviewState, selectedChallengeId, selectedFileId);
  const overviewRes = activeOverview?.data ?? null;
  const activeHex = unwrapScopedEvidence(hexState, selectedChallengeId, selectedFileId);
  const hexRes = activeHex?.data ?? null;
  const activeStr = unwrapScopedEvidence(strState, selectedChallengeId, selectedFileId);
  const strRes = activeStr?.data ?? null;
  const activeCarveScan = unwrapScopedEvidence(carveScanState, selectedChallengeId, selectedFileId);
  const carveScanRes = activeCarveScan?.data ?? null;
  const activeCarveSlice = unwrapScopedEvidence(carveSliceState, selectedChallengeId, selectedFileId);
  const carveSliceRes = activeCarveSlice?.data ?? null;
  const activeBinwalkJob = unwrapScopedEvidence(binwalkJobState, selectedChallengeId, selectedFileId);
  const binwalkJob = activeBinwalkJob?.data ?? null;
  const activeArchiveInspect = unwrapScopedEvidence(
    archiveInspectState,
    selectedChallengeId,
    selectedFileId,
  );
  const archiveInspectRes = activeArchiveInspect?.data ?? null;
  const activeArchiveExtract = unwrapScopedEvidence(
    archiveExtractState,
    selectedChallengeId,
    selectedFileId,
  );
  const archiveExtractRes = activeArchiveExtract?.data ?? null;
  const activeImg = unwrapScopedEvidence(imgState, selectedChallengeId, selectedFileId);
  const imgRes = activeImg?.data ?? null;
  const activeAudInspect = unwrapScopedEvidence(audInspectState, selectedChallengeId, selectedFileId);
  const audInspectRes = activeAudInspect?.data ?? null;
  const activeAudSpec = unwrapScopedEvidence(audSpecState, selectedChallengeId, selectedFileId);
  const audSpecRes = activeAudSpec?.data ?? null;
  const activeAudLsb = unwrapScopedEvidence(audLsbState, selectedChallengeId, selectedFileId);
  const audLsbRes = activeAudLsb?.data ?? null;
  const activePcapSummary = unwrapScopedEvidence(pcapSummaryState, selectedChallengeId, selectedFileId);
  const pcapSummaryRes = activePcapSummary?.data ?? null;
  const activePcapStream = unwrapScopedEvidence(pcapStreamState, selectedChallengeId, selectedFileId);
  const pcapStreamRes = activePcapStream?.data ?? null;
  const activeTsharkJob = unwrapScopedEvidence(tsharkJobState, selectedChallengeId, selectedFileId);
  const tsharkJob = activeTsharkJob?.data ?? null;

  const activeBinwalkJobId =
    binwalkJob && isActiveForensicsJobStatus(binwalkJob.status) ? binwalkJob.id : null;
  const activeTsharkJobId =
    tsharkJob && isActiveForensicsJobStatus(tsharkJob.status) ? tsharkJob.id : null;

  useEffect(() => {
    if (!activeBinwalkJobId || !selectedChallengeId || !selectedFileId) {
      return;
    }
    const boundChallengeId = selectedChallengeId;
    const boundFileId = selectedFileId;
    const boundEpoch = selectionEpochRef.current;
    let cancelled = false;
    let timerId: number | null = null;
    let attempts = 0;
    setBinwalkPollTimedOut(false);

    const pollJob = async () => {
      if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
        return;
      }
      attempts += 1;
      try {
        const updated = await api.getJob(activeBinwalkJobId);
        if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
          return;
        }
        if (updated.challenge_id !== boundChallengeId || updated.file_id !== boundFileId) {
          return;
        }
        setBinwalkJobState((prev) =>
          prev &&
          prev.challengeId === boundChallengeId &&
          prev.fileId === boundFileId &&
          prev.data.id === updated.id
            ? { ...prev, data: updated }
            : prev,
        );
        const pollStep = evaluateForensicsPollStep(updated.status, attempts, MAX_JOB_POLL_ATTEMPTS);
        if (pollStep === "continue") {
          timerId = window.setTimeout(() => {
            void pollJob();
          }, JOB_POLL_INTERVAL_MS);
        } else if (pollStep === "timeout_resume") {
          setBinwalkPollTimedOut(true);
        } else {
          setBinwalkPollTimedOut(false);
        }
      } catch (pollErr) {
        if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
          return;
        }
        setError(
          pollErr instanceof ApiClientError
            ? pollErr.message
            : "Stopped polling binwalk job after status check error.",
        );
      }
    };

    timerId = window.setTimeout(() => {
      void pollJob();
    }, JOB_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [activeBinwalkJobId, selectedChallengeId, selectedFileId, binwalkPollNonce]);

  useEffect(() => {
    if (!activeTsharkJobId || !selectedChallengeId || !selectedFileId) {
      return;
    }
    const boundChallengeId = selectedChallengeId;
    const boundFileId = selectedFileId;
    const boundEpoch = selectionEpochRef.current;
    let cancelled = false;
    let timerId: number | null = null;
    let attempts = 0;
    setTsharkPollTimedOut(false);

    const pollJob = async () => {
      if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
        return;
      }
      attempts += 1;
      try {
        const updated = await api.getJob(activeTsharkJobId);
        if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
          return;
        }
        if (updated.challenge_id !== boundChallengeId || updated.file_id !== boundFileId) {
          return;
        }
        setTsharkJobState((prev) =>
          prev &&
          prev.challengeId === boundChallengeId &&
          prev.fileId === boundFileId &&
          prev.data.id === updated.id
            ? { ...prev, data: updated }
            : prev,
        );
        const tsharkPollStep = evaluateForensicsPollStep(updated.status, attempts, MAX_JOB_POLL_ATTEMPTS);
        if (tsharkPollStep === "continue") {
          timerId = window.setTimeout(() => {
            void pollJob();
          }, JOB_POLL_INTERVAL_MS);
        } else if (tsharkPollStep === "timeout_resume") {
          setTsharkPollTimedOut(true);
        } else {
          setTsharkPollTimedOut(false);
        }
      } catch (pollErr) {
        if (cancelled || !mountedRef.current || selectionEpochRef.current !== boundEpoch) {
          return;
        }
        setError(
          pollErr instanceof ApiClientError
            ? pollErr.message
            : "Stopped polling tshark job after status check error.",
        );
      }
    };

    timerId = window.setTimeout(() => {
      void pollJob();
    }, JOB_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [activeTsharkJobId, selectedChallengeId, selectedFileId, tsharkPollNonce]);

  async function handleCancelForensicsJob(kind: "binwalk" | "tshark", jobId: string) {
    const boundEpoch = selectionEpochRef.current;
    const boundChallengeId = selectedChallengeId;
    const boundFileId = selectedFileId;
    try {
      const cancelledJob = await api.cancelJob(jobId);
      if (!mountedRef.current || selectionEpochRef.current !== boundEpoch) {
        return;
      }
      const setter = kind === "binwalk" ? setBinwalkJobState : setTsharkJobState;
      setter((prev) =>
        prev &&
        prev.challengeId === boundChallengeId &&
        prev.fileId === boundFileId &&
        prev.data.id === cancelledJob.id
          ? { ...prev, data: cancelledJob }
          : prev,
      );
      setNotice(`Cancelled ${kind} job.`);
    } catch (err) {
      if (mountedRef.current && selectionEpochRef.current === boundEpoch) {
        setError(err instanceof ApiClientError ? err.message : `Failed to cancel ${kind} job`);
      }
    }
  }

  const tabs: Array<{ id: ForensicsTab; label: string }> = [
    { id: "triage", label: "Triage & Metadata" },
    { id: "hex_strings", label: "Hex & Strings" },
    { id: "carving", label: "Embedded & Carving" },
    { id: "archives", label: "Archives" },
    { id: "image", label: "Image & Stego" },
    { id: "audio", label: "Audio Stego" },
    { id: "pcap", label: "Network (PCAP)" },
  ];

  return (
    <div className="lab-workspace space-y-4">
      <div className="lab-header flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
            <Microscope className="h-5 w-5 text-cyan-400" />
            Forensics & Steganography Lab
          </h1>
          <p className="text-xs text-slate-400">
            Clean-room offline artifact triage, flag-redacted hex/strings, controlled depth-1 archive & slice extraction, PNG/LSB/GIF stego, WAV spectrograms, and PCAP stream inspection.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {catalog ? (
            <Badge tone="cyan">
              <Activity className="h-3 w-3" />
              Tools:{" "}
              {Object.entries(catalog.tool_availability)
                .filter(([, ok]) => ok)
                .map(([k]) => k)
                .join(", ") || "pure-python"}
            </Badge>
          ) : null}
          {selectedChallengeId && onOpenChallenge ? (
            <Button variant="secondary" onClick={() => onOpenChallenge(selectedChallengeId)}>
              Open Bound Challenge
            </Button>
          ) : null}
        </div>
      </div>

      {/* Challenge & Artifact Selector + Encrypted Flag Vault Bar */}
      <Panel className="lab-input space-y-3 p-3">
        {bootstrapError ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
          >
            <span>{bootstrapError}</span>
            <Button
              type="button"
              variant="secondary"
              disabled={challengesLoading}
              onClick={() => void loadForensicsBootstrap()}
              className="px-2.5 py-1 text-xs"
            >
              Retry
            </Button>
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-2 md:grid-cols-12 md:items-end">
          <div className="md:col-span-4 space-y-1">
            <label className="block text-[11px] font-medium text-slate-400">
              Challenge Workspace (RBAC & Custom Flag Regex Scope)
            </label>
            <div className="flex items-center gap-2">
              <Input
                aria-label="Filter Forensics Lab challenges"
                value={challengeSearch}
                onChange={(e) => setChallengeSearch(e.target.value)}
                placeholder="Search challenges..."
                className="py-1 text-xs"
              />
              <label className="flex shrink-0 items-center gap-1 text-[11px] text-slate-400">
                <input
                  type="checkbox"
                  checked={includeArchivedChallenges}
                  onChange={(e) => setIncludeArchivedChallenges(e.target.checked)}
                  className="accent-cyan-400"
                />
                Archived
              </label>
            </div>
            <select
              aria-label="Forensics bound challenge"
              value={selectedChallengeId}
              onChange={(e) => {
                setSelectedChallengeId(e.target.value);
                setSelectedFileId("");
                setVaultedMaskedFlags([]);
              }}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
            >
              <option value="">— Select Challenge —</option>
              {allChallengeOptions.map((ch) => (
                <option key={ch.id} value={ch.id}>
                  {ch.title} ({ch.category} · {ch.status})
                </option>
              ))}
            </select>
            {(() => {
              const pickerNotice = deriveChallengePickerNotice(
                challengesTotal,
                challenges.length,
                Boolean(challengeSearch.trim()),
              );
              return pickerNotice.isTruncated ? (
                <div className="flex items-center justify-between gap-2 text-[10px] text-amber-300">
                  <span>{pickerNotice.message}</span>
                  <button
                    type="button"
                    disabled={challengesLoading}
                    onClick={() =>
                      void loadForensicsChallenges({
                        query: challengeSearch,
                        includeArchived: includeArchivedChallenges,
                        append: true,
                        offset: challenges.length,
                      })
                    }
                    className="shrink-0 text-cyan-300 underline hover:text-cyan-200 disabled:opacity-50"
                  >
                    {challengesLoading ? "Loading..." : "Load More"}
                  </button>
                </div>
              ) : null;
            })()}
          </div>

          <div className="md:col-span-5">
            <label className="mb-1 block text-[11px] font-medium text-slate-400">
              Target Artifact ({challengeFiles.length} file{challengeFiles.length === 1 ? "" : "s"})
            </label>
            <select
              aria-label="Forensics target artifact"
              value={selectedFileId}
              onChange={(e) => setSelectedFileId(e.target.value)}
              disabled={!selectedChallengeId || challengeFiles.length === 0}
              className="w-full rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100 disabled:opacity-50"
            >
              {challengeFiles.length === 0 ? (
                <option value="">No artifacts uploaded in challenge</option>
              ) : (
                challengeFiles.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.is_extracted_child ? "[CHILD] " : ""}
                    {f.original_filename} ({f.size_bytes} B · {f.detected_mime})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2 md:col-span-3">
            <label
              className={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-md border border-cyan-400/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 ${
                !selectedChallengeId || uploading || !forensicsArchived.canUploadArtifact
                  ? "pointer-events-none opacity-50"
                  : ""
              }`}
            >
              <Upload className="h-3.5 w-3.5" />
              {uploading ? "Uploading..." : "Upload Artifact"}
              <input
                type="file"
                onChange={(e) => void handleUploadArtifact(e)}
                className="hidden"
                disabled={!selectedChallengeId || uploading || !forensicsArchived.canUploadArtifact}
              />
            </label>
            {selectedFile ? (
              <Button
                type="button"
                variant="secondary"
                disabled={busyDownloadKey === `download:${selectedChallengeId}:${selectedFile.id}`}
                onClick={() => void handleDownloadArtifact(selectedFile.id, selectedFile.original_filename)}
                className="px-2.5 py-1.5 text-xs"
              >
                <Download className="h-3.5 w-3.5" />
                Download
              </Button>
            ) : null}
          </div>
        </div>

        {forensicsArchived.isArchived && forensicsArchived.notice ? (
          <div
            role="status"
            className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
          >
            {forensicsArchived.notice}
          </div>
        ) : null}

        <form onSubmit={(e) => void handleSaveFlagCandidate(e)} className="flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-2.5">
          <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            <span>Encrypted Flag Vault:</span>
          </div>
          <Input
            value={manualFlagInput}
            onChange={(e) => setManualFlagInput(e.target.value)}
            placeholder="Vault visual/spectrogram flag candidate (encrypted via MultiFernet)..."
            className="max-w-md py-1 text-xs"
          />
          <Button
            type="submit"
            variant="secondary"
            disabled={
              !selectedChallengeId ||
              !manualFlagInput.trim() ||
              busySaveKey === `save-flag:${selectedChallengeId}`
            }
            className="px-2.5 py-1 text-xs"
          >
            <Flag className="h-3.5 w-3.5 text-emerald-400" />
            Save Encrypted Flag Candidate
          </Button>
          {selectedFile ? (
            <span className="ml-auto font-mono text-[11px] text-slate-500">
              SHA256: {selectedFile.sha256.slice(0, 16)}…
              {selectedFile.is_extracted_child ? " · [EXTRACTED CHILD]" : ""}
            </span>
          ) : null}
        </form>
      </Panel>

      {/* Timeout & Execution Boundary Notice */}
      {catalog ? (
        <div className="rounded-md border border-slate-800 bg-[#0D131C] px-3 py-2 text-[11px] text-slate-400">
          <span className="font-semibold text-slate-300">Execution & Timeout Semantics: </span>
          {catalog.timeout_semantics}
        </div>
      ) : null}

      {error ? (
        <div role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
          {error}
        </div>
      ) : null}

      {notice ? (
        <div role="alert" className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
          {notice}
        </div>
      ) : null}

      {vaultedMaskedFlags.length > 0 ? (
        <div role="alert" className="flex flex-wrap items-center gap-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span className="font-semibold">
            Auto-vaulted {vaultedMaskedFlags.length} encrypted flag candidate(s) (redacted from UI/blobs/logs):
          </span>
          {vaultedMaskedFlags.map((mf) => (
            <Badge key={mf} tone="success" className="font-mono">
              {mf}
            </Badge>
          ))}
        </div>
      ) : null}

      {/* Subtabs */}
      <div className="lab-tools flex flex-wrap gap-1.5">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            aria-pressed={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
              tab === t.id
                ? "border-cyan-500/30 bg-[#172130] text-cyan-300"
                : "border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {!selectedFile ? (
        <EmptyState
          icon={<FolderOpen className="h-5 w-5 text-cyan-400" />}
          title="Select or upload a challenge artifact"
          description="Choose a challenge above and upload or select a binary, image, archive, WAV audio file, or PCAP capture to begin offline forensic inspection."
        />
      ) : (
        <>
          {/* TAB 1: Triage & Metadata */}
          {tab === "triage" ? (
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-3">
                  <label className="flex items-center gap-2 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={runExiftool}
                      onChange={(e) => setRunExiftool(e.target.checked)}
                    />
                    Run isolated ExifTool metadata pass
                  </label>
                  <Button
                    variant="primary"
                    disabled={busy}
                    onClick={() =>
                      void runOperation(async (ctx) => {
                        const res = await api.forensicsOverview(
                          ctx.challengeId,
                          ctx.fileId,
                          runExiftool,
                        );
                        if (!ctx.isCurrent()) return;
                        setOverviewState({
                          challengeId: ctx.challengeId,
                          fileId: ctx.fileId,
                          filename: ctx.filename,
                          data: res,
                        });
                        recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                      })
                    }
                  >
                    <Search className="h-3.5 w-3.5" />
                    Run Structural Triage
                  </Button>
                </div>
                {activeOverview && overviewRes ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="secondary"
                      disabled={busySaveKey !== null}
                      className="text-xs"
                      onClick={() =>
                        void saveForensicsFinding(
                          activeOverview,
                          `Forensics Triage: ${overviewRes.filename} (${overviewRes.type_info.detected_kind})`,
                          formatTriageFindingContent(overviewRes),
                        )
                      }
                    >
                      <FilePlus2 className="h-3.5 w-3.5" />
                      Save Finding
                    </Button>
                    <Button
                      variant="ghost"
                      disabled={busySaveKey !== null}
                      className="text-xs"
                      onClick={() =>
                        void saveForensicsNote(
                          activeOverview,
                          `Forensics Triage Note: ${overviewRes.filename}`,
                          formatTriageFindingContent(overviewRes),
                        )
                      }
                    >
                      <FileText className="h-3.5 w-3.5" />
                      Save Note
                    </Button>
                  </div>
                ) : null}
              </div>

              {overviewRes ? (
                <div className="space-y-4 text-xs">
                  {overviewRes.type_info.extension_mismatch ? (
                    <div role="alert" className="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-amber-200">
                      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                      <span>
                        <strong>Extension / Magic Mismatch:</strong>{" "}
                        {overviewRes.type_info.mismatch_reason || "Declared extension differs from file magic."}
                      </span>
                    </div>
                  ) : null}

                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <RaisedPanel className="space-y-1.5 p-3">
                      <div className="font-semibold text-cyan-300">Magic & Digests</div>
                      <div className="font-mono text-[11px] text-slate-300">
                        <div>Kind: {overviewRes.type_info.detected_kind}</div>
                        <div>MIME: {overviewRes.type_info.libmagic_mime}</div>
                        <div>Desc: {overviewRes.type_info.libmagic_description}</div>
                        <div>Size: {overviewRes.hashes.size_bytes} bytes</div>
                        <div className="truncate">SHA256: {overviewRes.hashes.sha256}</div>
                        <div>SHA1: {overviewRes.hashes.sha1}</div>
                        <div>MD5: {overviewRes.hashes.md5}</div>
                      </div>
                    </RaisedPanel>

                    <RaisedPanel className="space-y-1.5 p-3">
                      <div className="font-semibold text-cyan-300">Container Header & Entropy</div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="cyan">H = {overviewRes.entropy.overall} bits/B</Badge>
                        <Badge
                          tone={
                            overviewRes.entropy.high_entropy ||
                            countHighEntropyBlocks(overviewRes.entropy) > 0
                              ? "warn"
                              : "neutral"
                          }
                        >
                          {describeForensicsEntropy(overviewRes.entropy)} (
                          {countHighEntropyBlocks(overviewRes.entropy)}/
                          {overviewRes.entropy.blocks.length} high-H blocks)
                        </Badge>
                      </div>
                      <pre className="max-h-36 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-200">
                        {JSON.stringify(overviewRes.structural_header, null, 2)}
                      </pre>
                    </RaisedPanel>
                  </div>

                  {overviewRes.embedded.trailing_data ||
                  overviewRes.embedded.embedded_signatures.length > 0 ? (
                    <RaisedPanel className="space-y-1 p-3 font-mono text-[11px] text-amber-200">
                      {overviewRes.embedded.trailing_data ? (
                        <div>
                          Trailing EOF payload: {overviewRes.embedded.trailing_data.trailing_bytes} B
                          after {overviewRes.embedded.trailing_data.format.toUpperCase()} EOF (@0x
                          {overviewRes.embedded.trailing_data.eof_offset.toString(16)})
                        </div>
                      ) : null}
                      {overviewRes.embedded.embedded_signatures.length > 0 ? (
                        <div>
                          Embedded signatures ({overviewRes.embedded.embedded_signatures.length}):{" "}
                          {overviewRes.embedded.embedded_signatures
                            .slice(0, 6)
                            .map((s) => `${s.signature} @0x${s.offset.toString(16)}`)
                            .join(", ")}
                        </div>
                      ) : null}
                    </RaisedPanel>
                  ) : null}

                  {overviewRes.metadata.pillow_warning ? (
                    <div role="alert" className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-200">
                      {overviewRes.metadata.pillow_warning}
                    </div>
                  ) : null}

                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <RaisedPanel className="space-y-1.5 p-3">
                      <div className="font-semibold text-slate-200">Bounded Pillow Metadata</div>
                      <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-300">
                        {overviewRes.metadata.pillow
                          ? JSON.stringify(overviewRes.metadata.pillow, null, 2)
                          : "(not an image or no Pillow metadata)"}
                      </pre>
                    </RaisedPanel>

                    <RaisedPanel className="space-y-1.5 p-3">
                      <div className="font-semibold text-slate-200">Sanitized ExifTool Output</div>
                      <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-300">
                        {overviewRes.metadata.exiftool
                          ? JSON.stringify(overviewRes.metadata.exiftool, null, 2)
                          : overviewRes.metadata.exiftool_stderr || "(not executed or unavailable)"}
                      </pre>
                    </RaisedPanel>
                  </div>

                  <div className="text-[11px] text-slate-500">{overviewRes.limitations}</div>
                </div>
              ) : null}
            </Panel>
          ) : null}

          {/* TAB 2: Redacted Hex & Strings */}
          {tab === "hex_strings" ? (
            <div className="space-y-4">
              <Panel className="space-y-3 p-4">
                <div className="flex flex-wrap items-end justify-between gap-2">
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="w-28">
                      <label className="mb-1 block text-[11px] text-slate-400">Offset (bytes)</label>
                      <Input
                        type="number"
                        min={0}
                        value={hexOffset}
                        onChange={(e) => setHexOffset(Math.max(0, Number(e.target.value) || 0))}
                        className="py-1 text-xs"
                      />
                    </div>
                    <div className="w-24">
                      <label className="mb-1 block text-[11px] text-slate-400">Limit</label>
                      <select
                        aria-label="Hex byte limit"
                        value={hexLimit}
                        onChange={(e) => setHexLimit(Number(e.target.value) || 512)}
                        className="w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value={256}>256 B</option>
                        <option value={512}>512 B</option>
                        <option value={1024}>1024 B</option>
                        <option value={2048}>2048 B</option>
                        <option value={4096}>4096 B</option>
                      </select>
                    </div>
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={() =>
                        void runOperation(async (ctx) => {
                          const res = await api.forensicsHex(
                            ctx.challengeId,
                            ctx.fileId,
                            hexOffset,
                            hexLimit,
                          );
                          if (!ctx.isCurrent()) return;
                          setHexState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: res,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                        })
                      }
                    >
                      <FileCode2 className="h-3.5 w-3.5" />
                      Load Redacted Hex
                    </Button>
                    {hexRes ? (
                      <>
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-xs"
                          disabled={busy || hexOffset === 0}
                          onClick={() => {
                            const prevOff = Math.max(0, hexOffset - hexLimit);
                            setHexOffset(prevOff);
                            void runOperation(async (ctx) => {
                              const res = await api.forensicsHex(
                                ctx.challengeId,
                                ctx.fileId,
                                prevOff,
                                hexLimit,
                              );
                              if (!ctx.isCurrent()) return;
                              setHexState({
                                challengeId: ctx.challengeId,
                                fileId: ctx.fileId,
                                filename: ctx.filename,
                                data: res,
                              });
                              recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                            });
                          }}
                        >
                          Prev Page
                        </Button>
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-xs"
                          disabled={busy || hexOffset + hexLimit >= hexRes.total_size}
                          onClick={() => {
                            const nextOff = hexOffset + hexLimit;
                            setHexOffset(nextOff);
                            void runOperation(async (ctx) => {
                              const res = await api.forensicsHex(
                                ctx.challengeId,
                                ctx.fileId,
                                nextOff,
                                hexLimit,
                              );
                              if (!ctx.isCurrent()) return;
                              setHexState({
                                challengeId: ctx.challengeId,
                                fileId: ctx.fileId,
                                filename: ctx.filename,
                                data: res,
                              });
                              recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                            });
                          }}
                        >
                          Next Page
                        </Button>
                      </>
                    ) : null}
                  </div>
                  {hexRes ? (
                    <Badge tone={hexRes.redacted_spans_count > 0 ? "warn" : "neutral"}>
                      Redacted spans: {hexRes.redacted_spans_count}
                    </Badge>
                  ) : null}
                </div>

                {hexRes ? (
                  <div className="max-h-80 overflow-auto rounded-md border border-slate-800 bg-[#06090E] p-3 font-mono text-[11px] leading-5">
                    {hexRes.lines.map((ln) => (
                      <div key={ln.offset} className="grid grid-cols-[90px_1fr_150px] gap-3">
                        <span className="text-cyan-400/80">{ln.offset_hex}</span>
                        <span className="text-slate-300">{ln.hex}</span>
                        <span className="text-slate-500">{ln.ascii}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
              </Panel>

              <Panel className="space-y-3 p-4">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="w-24">
                    <label className="mb-1 block text-[11px] text-slate-400">Min Len</label>
                    <Input
                      type="number"
                      min={3}
                      max={64}
                      value={strMinLen}
                      onChange={(e) => setStrMinLen(Math.max(3, Math.min(64, Number(e.target.value) || 4)))}
                      className="py-1 text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">Encoding</label>
                    <select
                      aria-label="Strings encoding"
                      value={strEncoding}
                      onChange={(e) => setStrEncoding(e.target.value as typeof strEncoding)}
                      className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      <option value="both">ASCII + UTF-16LE/BE</option>
                      <option value="ascii">ASCII only</option>
                      <option value="utf16le">UTF-16LE only</option>
                      <option value="utf16be">UTF-16BE only</option>
                    </select>
                  </div>
                  <div className="w-28">
                    <label className="mb-1 block text-[11px] text-slate-400">Window Start</label>
                    <Input
                      type="number"
                      min={0}
                      value={strOffsetStart}
                      onChange={(e) => setStrOffsetStart(Math.max(0, Number(e.target.value) || 0))}
                      className="py-1 text-xs"
                    />
                  </div>
                  <div className="min-w-48 flex-1">
                    <label className="mb-1 block text-[11px] text-slate-400">
                      Post-Redaction Filter
                    </label>
                    <Input
                      value={strQuery}
                      onChange={(e) => setStrQuery(e.target.value)}
                      placeholder="Filter redacted strings..."
                      className="py-1 text-xs"
                    />
                  </div>
                  <Button
                    variant="primary"
                    disabled={busy}
                    onClick={() =>
                      void runOperation(async (ctx) => {
                        const res = await api.forensicsStrings(ctx.challengeId, ctx.fileId, {
                          min_len: strMinLen,
                          encoding: strEncoding,
                          query: strQuery.trim() || null,
                          offset_start: strOffsetStart,
                          max_results: 250,
                        });
                        if (!ctx.isCurrent()) return;
                        setStrState({
                          challengeId: ctx.challengeId,
                          fileId: ctx.fileId,
                          filename: ctx.filename,
                          data: res,
                        });
                        recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                      })
                    }
                  >
                    <Search className="h-3.5 w-3.5" />
                    Extract Strings
                  </Button>
                </div>

                {activeStr && strRes ? (
                  <div className="space-y-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                      <span>
                        Returned {strRes.returned_count} of {strRes.total_matched} match(es) across{" "}
                        {strRes.bytes_scanned} B
                        {strRes.omitted_boundary_runs > 0
                          ? ` (${strRes.omitted_boundary_runs} boundary run(s) withheld fail-closed)`
                          : ""}
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="secondary"
                          disabled={busySaveKey !== null}
                          className="px-2 py-1 text-[11px]"
                          onClick={() =>
                            void saveForensicsFinding(
                              activeStr,
                              `Forensics Strings (${activeStr.filename})`,
                              strRes.entries
                                .slice(0, 30)
                                .map((e) => `${e.offset_hex} [${e.encoding}] ${e.value}`)
                                .join("\n"),
                              "info",
                            )
                          }
                        >
                          <FilePlus2 className="h-3 w-3" />
                          Save Top Strings Finding
                        </Button>
                        <Button
                          variant="ghost"
                          disabled={busySaveKey !== null}
                          className="px-2 py-1 text-[11px]"
                          onClick={() =>
                            void saveForensicsNote(
                              activeStr,
                              `Forensics Strings Note (${activeStr.filename})`,
                              strRes.entries
                                .slice(0, 30)
                                .map((e) => `${e.offset_hex} [${e.encoding}] ${e.value}`)
                                .join("\n"),
                            )
                          }
                        >
                          <FileText className="h-3 w-3" />
                          Save Note
                        </Button>
                      </div>
                    </div>
                    <div className="max-h-72 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                      {strRes.entries.map((entry, idx) => (
                        <div
                          key={`${entry.offset}-${entry.encoding}-${idx}`}
                          className="grid grid-cols-[95px_75px_1fr] gap-2 border-b border-slate-900 py-0.5"
                        >
                          <span className="text-cyan-400">{entry.offset_hex}</span>
                          <span className="text-slate-500">{entry.encoding}</span>
                          <span className="break-all text-slate-200">{entry.value}</span>
                        </div>
                      ))}
                    </div>
                    <div className="text-[11px] text-slate-500">{strRes.limitations}</div>
                  </div>
                ) : null}
              </Panel>
            </div>
          ) : null}

          {/* TAB 3: Embedded Signatures & Safe Carving */}
          {tab === "carving" ? (
            <div className="space-y-4">
              <Panel className="space-y-4 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={() =>
                        void runOperation(async (ctx) => {
                          const res = await api.forensicsCarve(ctx.challengeId, ctx.fileId, {
                            mode: "scan",
                          });
                          if (!ctx.isCurrent()) return;
                          setCarveScanState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: res,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                        })
                      }
                    >
                      <Layers className="h-3.5 w-3.5" />
                      Scan Embedded Headers & Trailing EOF
                    </Button>
                    <Button
                      variant="secondary"
                      disabled={busy || !forensicsArchived.canSubmitJobs}
                      onClick={() => {
                        if (!forensicsArchived.canSubmitJobs) {
                          return;
                        }
                        const validated = validateAndBuildToolParams("binwalk", forensicsToolDrafts);
                        if (!validated.valid) {
                          setForensicsToolErrors(validated.fieldErrors);
                          setError(validated.summaryError);
                          return;
                        }
                        setForensicsToolErrors({});
                        void runOperation(async (ctx) => {
                          const job = await api.submitJob(ctx.challengeId, {
                            tool_id: "binwalk",
                            file_id: ctx.fileId,
                            params: validated.params,
                          });
                          if (!ctx.isCurrent()) return;
                          setBinwalkJobState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: job,
                          });
                        });
                      }}
                    >
                      <Play className="h-3.5 w-3.5" />
                      Run Allowlisted Binwalk Signature Scan
                    </Button>
                  </div>
                  <span className="text-[11px] text-slate-500">
                    Never invokes binwalk -e; carving scrubs flag spans before blob promotion.
                  </span>
                </div>

                <div className="rounded-md border border-slate-800 bg-[#06090E] p-3">
                  <ToolParametersForm
                    toolId="binwalk"
                    drafts={forensicsToolDrafts}
                    fieldErrors={forensicsToolErrors}
                    disabled={busy || !forensicsArchived.canSubmitJobs}
                    idPrefix="forensics-binwalk"
                    onChangeDrafts={(updater) => {
                      setForensicsToolDrafts(updater);
                      setForensicsToolErrors({});
                    }}
                    onResetToolDraft={(tid) => {
                      setForensicsToolDrafts((prev) => resetSingleToolParamsDraft(prev, tid));
                      setForensicsToolErrors({});
                    }}
                  />
                </div>

                {carveScanRes?.candidates ? (
                  <div className="space-y-2 text-xs">
                    {carveScanRes.candidates.length === 0 ? (
                      <div className="rounded border border-slate-800 bg-[#06090E] p-3 text-slate-400">
                        No secondary embedded signatures or trailing EOF payloads detected in scanned window (
                        {carveScanRes.bytes_scanned} B).
                      </div>
                    ) : (
                      carveScanRes.candidates.map((cand) => (
                        <RaisedPanel
                          key={cand.index}
                          className="flex flex-wrap items-center justify-between gap-2 p-2.5"
                        >
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-cyan-300">{cand.offset_hex}</span>
                              <Badge tone="cyan">{cand.kind}</Badge>
                              <Badge tone={cand.exact_bounds ? "success" : "warn"}>
                                {cand.exact_bounds ? "Verified EOF" : "Bounded Slice"} ({cand.length} B)
                              </Badge>
                            </div>
                            <div className="text-slate-300">{cand.description}</div>
                          </div>
                          <Button
                            variant="secondary"
                            className="px-2.5 py-1 text-xs"
                            onClick={() => {
                              setCarveOffset(cand.offset);
                              setCarveLength(cand.length);
                              setCarveLabel(cand.suggested_filename);
                            }}
                          >
                            Stage Slice ({cand.suggested_filename})
                          </Button>
                        </RaisedPanel>
                      ))
                    )}
                  </div>
                ) : null}

                <div className="grid grid-cols-1 gap-2 border-t border-slate-800 pt-3 md:grid-cols-12 md:items-end">
                  <div className="md:col-span-2">
                    <label className="mb-1 block text-[11px] text-slate-400">Slice Offset</label>
                    <Input
                      type="number"
                      min={0}
                      value={carveOffset}
                      onChange={(e) => setCarveOffset(Math.max(0, Number(e.target.value) || 0))}
                      className="py-1 text-xs"
                    />
                  </div>
                  <div className="md:col-span-2">
                    <label className="mb-1 block text-[11px] text-slate-400">Length (max 16 MiB)</label>
                    <Input
                      type="number"
                      min={1}
                      max={16777216}
                      value={carveLength}
                      onChange={(e) => setCarveLength(Math.max(1, Number(e.target.value) || 1024))}
                      className="py-1 text-xs"
                    />
                  </div>
                  <div className="md:col-span-4">
                    <label className="mb-1 block text-[11px] text-slate-400">Child Filename</label>
                    <Input
                      value={carveLabel}
                      onChange={(e) => setCarveLabel(e.target.value)}
                      className="py-1 text-xs"
                    />
                  </div>
                  <div className="flex gap-2 md:col-span-4">
                    <Button
                      variant="secondary"
                      disabled={busy}
                      onClick={() =>
                        void runOperation(async (ctx) => {
                          const res = await api.forensicsCarve(ctx.challengeId, ctx.fileId, {
                            mode: "extract_slice",
                            offset: carveOffset,
                            length: carveLength,
                            label: carveLabel || "carved_slice.bin",
                            promote_to_challenge_file: false,
                          });
                          if (!ctx.isCurrent()) return;
                          setCarveSliceState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: res,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                        })
                      }
                      className="flex-1 text-xs"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      Preview Slice
                    </Button>
                    <Button
                      variant="primary"
                      disabled={busy || !forensicsArchived.canPromoteChildren}
                      onClick={() => {
                        if (!forensicsArchived.canPromoteChildren) {
                          return;
                        }
                        void runOperation(async (ctx) => {
                          const res = await api.forensicsCarve(ctx.challengeId, ctx.fileId, {
                            mode: "extract_slice",
                            offset: carveOffset,
                            length: carveLength,
                            label: carveLabel || "carved_slice.bin",
                            promote_to_challenge_file: true,
                          });
                          if (!ctx.isCurrent()) return;
                          setCarveSliceState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: res,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                          await loadFilesForChallenge(ctx.challengeId, ctx.fileId);
                          if (!ctx.isCurrent()) return;
                          if (res.promoted_file) {
                            setNotice(
                              `Promoted scrubbed child artifact '${res.promoted_file.sanitized_filename}' (${res.promoted_file.size_bytes} B).`,
                            );
                          }
                        });
                      }}
                      className="flex-1 text-xs"
                    >
                      Promote to Challenge
                    </Button>
                  </div>
                </div>

                {carveSliceRes ? (
                  <RaisedPanel className="space-y-2 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Badge tone={carveSliceRes.promoted ? "success" : "cyan"}>
                          {carveSliceRes.promoted ? "Promoted Child File" : "In-Memory Slice Preview"}
                        </Badge>
                        <span className="font-mono text-slate-300">
                          {carveSliceRes.detected_mime} — {carveSliceRes.magic_description}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-400">
                          scrubbed spans={carveSliceRes.redacted_spans_count ?? 0}
                        </span>
                        {carveSliceRes.promoted_file ? (
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="ghost"
                              className="px-2 py-0.5 text-[11px]"
                              disabled={
                                busyDownloadKey ===
                                `download:${selectedChallengeId}:${carveSliceRes.promoted_file.challenge_file_id}`
                              }
                              onClick={() =>
                                void handleDownloadArtifact(
                                  carveSliceRes.promoted_file!.challenge_file_id,
                                  carveSliceRes.promoted_file!.sanitized_filename,
                                )
                              }
                            >
                              <Download className="h-3 w-3" />
                              Download Child
                            </Button>
                            <Button
                              variant="ghost"
                              className="px-2 py-0.5 text-[11px]"
                              onClick={() =>
                                setSelectedFileId(carveSliceRes.promoted_file!.challenge_file_id)
                              }
                            >
                              Inspect Child
                            </Button>
                          </div>
                        ) : null}
                      </div>
                    </div>
                    {carveSliceRes.preview_hex_lines ? (
                      <div className="max-h-48 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                        {carveSliceRes.preview_hex_lines.map((ln) => (
                          <div key={ln.offset} className="grid grid-cols-[85px_1fr_140px] gap-2">
                            <span className="text-cyan-400">{ln.offset_hex}</span>
                            <span className="text-slate-300">{ln.hex}</span>
                            <span className="text-slate-500">{ln.ascii}</span>
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </RaisedPanel>
                ) : null}
              </Panel>

              {binwalkJob ? (
                <div className="space-y-2">
                  {isActiveForensicsJobStatus(binwalkJob.status) ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200">
                      <span>
                        {binwalkPollTimedOut
                          ? `Still running (${binwalkJob.status}) — polling paused after timeout.`
                          : `Binwalk job ${binwalkJob.status} — polling live status...`}
                      </span>
                      <div className="flex items-center gap-2">
                        {binwalkPollTimedOut ? (
                          <Button
                            variant="secondary"
                            className="px-2 py-0.5 text-xs"
                            onClick={() => {
                              setBinwalkPollTimedOut(false);
                              setBinwalkPollNonce((n) => n + 1);
                            }}
                          >
                            Resume polling
                          </Button>
                        ) : null}
                        <Button
                          variant="ghost"
                          className="px-2 py-0.5 text-xs"
                          onClick={() => void handleCancelForensicsJob("binwalk", binwalkJob.id)}
                        >
                          Cancel Job
                        </Button>
                      </div>
                    </div>
                  ) : null}
                  <OutputDock job={binwalkJob} />
                </div>
              ) : null}
            </div>
          ) : null}

          {/* TAB 4: Controlled Archive Extraction */}
          {tab === "archives" ? (
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-end justify-between gap-3">
                <div className="flex flex-wrap items-end gap-2">
                  <Button
                    variant="primary"
                    disabled={busy}
                    onClick={() =>
                      void runOperation(async (ctx) => {
                        const res = await api.forensicsArchive(ctx.challengeId, ctx.fileId, {
                          mode: "inspect",
                        });
                        if (!ctx.isCurrent()) return;
                        setArchiveInspectState({
                          challengeId: ctx.challengeId,
                          fileId: ctx.fileId,
                          filename: ctx.filename,
                          data: res,
                        });
                        setSelectedArchiveIndices([]);
                        recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                      })
                    }
                  >
                    <Search className="h-3.5 w-3.5" />
                    Inspect Archive Manifest
                  </Button>
                  <div className="w-28">
                    <label className="mb-1 block text-[11px] text-slate-400">Max Files (≤32)</label>
                    <Input
                      type="number"
                      min={1}
                      max={32}
                      value={archiveMaxFiles}
                      onChange={(e) =>
                        setArchiveMaxFiles(Math.max(1, Math.min(32, Number(e.target.value) || 16)))
                      }
                      className="py-1 text-xs"
                    />
                  </div>
                  <Button
                    variant="secondary"
                    disabled={busy || !forensicsArchived.canExtractArchives}
                    onClick={() => {
                      if (!forensicsArchived.canExtractArchives) {
                        return;
                      }
                      void runOperation(async (ctx) => {
                        const res = await api.forensicsArchive(
                          ctx.challengeId,
                          ctx.fileId,
                          buildArchiveExtractPayload(selectedArchiveIndices, archiveMaxFiles),
                        );
                        if (!ctx.isCurrent()) return;
                        setArchiveExtractState({
                          challengeId: ctx.challengeId,
                          fileId: ctx.fileId,
                          filename: ctx.filename,
                          data: res,
                        });
                        recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                        await loadFilesForChallenge(ctx.challengeId, ctx.fileId);
                        if (!ctx.isCurrent()) return;
                        setNotice(
                          `Extracted ${res.extracted_files?.length ?? 0} scrubbed child file(s) (${res.total_extracted_bytes ?? 0} B).`,
                        );
                      });
                    }}
                  >
                    Extract Safe Entries to Challenge
                  </Button>
                </div>
                <span className="text-[11px] text-slate-500">
                  Depth=1 · ≤32 files · ≤16 MiB/entry · ≤64 MiB total · ≤100:1 ratio · 200 MB challenge quota
                </span>
              </div>

              {archiveInspectRes ? (
                <div className="space-y-3 text-xs">
                  {archiveInspectRes.warnings?.map((w, i) => (
                    <div
                      key={i}
                      role="alert"
                      className="flex items-center gap-2 rounded border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-200"
                    >
                      <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                      <span>{w}</span>
                    </div>
                  ))}

                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
                    <Badge tone="cyan">Format: {archiveInspectRes.archive_format}</Badge>
                    <Badge tone="neutral">Entries: {archiveInspectRes.total_entries ?? 0}</Badge>
                    <Badge tone="neutral">
                      Declared Uncompressed: {archiveInspectRes.declared_uncompressed_bytes ?? 0} B
                    </Badge>
                  </div>

                  <div className="max-h-72 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2">
                    {(archiveInspectRes.entries ?? []).map((ent, idx) => {
                      const entryIdx = getArchiveEntrySelectionKey(ent, idx);
                      const checked = isArchiveEntrySelected(selectedArchiveIndices, entryIdx);
                      return (
                        <div
                          key={`entry-${entryIdx}`}
                          className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-900 py-1.5"
                        >
                          <label className="flex items-center gap-2 font-mono text-[11px] text-slate-200">
                            <input
                              type="checkbox"
                              disabled={!ent.extractable}
                              checked={checked}
                              onChange={(e) => {
                                setSelectedArchiveIndices((prev) =>
                                  toggleArchiveEntryIndex(prev, entryIdx, e.target.checked),
                                );
                              }}
                            />
                            <span className="text-slate-500">#{entryIdx}</span>
                            <span>{ent.name}</span>
                          </label>
                          <div className="flex flex-wrap items-center gap-1.5">
                            {ent.is_traversal ? <Badge tone="danger">ZIP-SLIP</Badge> : null}
                            {ent.is_symlink ? <Badge tone="danger">SYMLINK/LINK</Badge> : null}
                            {ent.is_special ? <Badge tone="danger">SPECIAL</Badge> : null}
                            {ent.encrypted ? <Badge tone="warn">ENCRYPTED</Badge> : null}
                            {ent.bomb_indicator ? <Badge tone="danger">BOMB LIMIT</Badge> : null}
                            {ent.extractable ? <Badge tone="success">SAFE</Badge> : null}
                            <span className="font-mono text-[10px] text-slate-500">
                              {ent.size_bytes !== null ? `${ent.size_bytes} B` : "stream"}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : null}

              {archiveExtractRes ? (
                <RaisedPanel className="space-y-2 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-emerald-300">
                      Promoted {archiveExtractRes.extracted_files?.length ?? 0} Child Artifact(s)
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      Remaining Challenge Quota:{" "}
                      {archiveExtractRes.challenge_quota_remaining_bytes ?? 0} B
                    </span>
                  </div>
                  {(archiveExtractRes.extracted_files ?? []).map((cf) => (
                    <div
                      key={cf.challenge_file_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#06090E] px-2.5 py-1.5"
                    >
                      <div className="font-mono text-[11px] text-slate-200">
                        {cf.sanitized_filename} ({cf.size_bytes} B · {cf.detected_mime})
                      </div>
                      <div className="flex items-center gap-1.5">
                        {cf.is_nested_archive ? (
                          <Badge tone="warn">Nested Archive (Depth=1 Not Expanded)</Badge>
                        ) : null}
                        {cf.redacted_flag_spans > 0 ? (
                          <Badge tone="success">Scrubbed {cf.redacted_flag_spans} flag span(s)</Badge>
                        ) : null}
                        <Button
                          variant="ghost"
                          className="px-2 py-0.5 text-[11px]"
                          disabled={
                            busyDownloadKey ===
                            `download:${selectedChallengeId}:${cf.challenge_file_id}`
                          }
                          onClick={() =>
                            void handleDownloadArtifact(cf.challenge_file_id, cf.sanitized_filename)
                          }
                        >
                          <Download className="h-3 w-3" />
                          Download
                        </Button>
                        <Button
                          variant="ghost"
                          className="px-2 py-0.5 text-[11px]"
                          onClick={() => setSelectedFileId(cf.challenge_file_id)}
                        >
                          Inspect Child
                        </Button>
                      </div>
                    </div>
                  ))}
                  {(archiveExtractRes.skipped_entries ?? []).length > 0 ? (
                    <div className="space-y-1 pt-1 text-[11px] text-amber-300">
                      <div className="font-semibold">Skipped / Rejected Entries:</div>
                      {(archiveExtractRes.skipped_entries ?? []).map((sk, idx) => (
                        <div key={`${sk.archive_entry}-${idx}`} className="font-mono">
                          • {sk.archive_entry}: {sk.reason}
                        </div>
                      ))}
                    </div>
                  ) : null}
                  <div className="text-[11px] text-slate-500">{archiveExtractRes.limitations}</div>
                </RaisedPanel>
              ) : null}
            </Panel>
          ) : null}

          {/* TAB 5: Image Steganography & PNG Repair */}
          {tab === "image" ? (
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-end gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Image Mode</label>
                  <select
                    aria-label="Image forensics mode"
                    value={imgMode}
                    onChange={(e) => setImgMode(e.target.value as typeof imgMode)}
                    className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-1.5 text-xs text-slate-100"
                  >
                    <option value="png_chunks">PNG Chunks & CRC Validator</option>
                    <option value="ihdr_repair">PNG Non-Destructive IHDR Repair</option>
                    <option value="bit_plane">Bit-Plane Viewer (0..7)</option>
                    <option value="lsb_extract">LSB Bitstream Extractor</option>
                    <option value="palette">Indexed Palette Inspector</option>
                    <option value="gif_frames">GIF Frame Splitter</option>
                  </select>
                </div>

                {imgMode === "bit_plane" ? (
                  <>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Channel</label>
                      <select
                        aria-label="Bit-plane channel"
                        value={imgChannel}
                        onChange={(e) => setImgChannel(e.target.value as typeof imgChannel)}
                        className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value="R">Red (R)</option>
                        <option value="G">Green (G)</option>
                        <option value="B">Blue (B)</option>
                        <option value="A">Alpha (A)</option>
                        <option value="gray">Luminance (Gray)</option>
                      </select>
                    </div>
                    <div className="w-24">
                      <label className="mb-1 block text-[11px] text-slate-400">Plane (0-7)</label>
                      <Input
                        type="number"
                        min={0}
                        max={7}
                        value={imgBitPlane}
                        onChange={(e) =>
                          setImgBitPlane(Math.max(0, Math.min(7, Number(e.target.value) || 0)))
                        }
                        className="py-1 text-xs"
                      />
                    </div>
                  </>
                ) : null}

                {imgMode === "lsb_extract" ? (
                  <>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Channels</label>
                      <select
                        aria-label="LSB channels"
                        value={imgLsbChannels}
                        onChange={(e) => setImgLsbChannels(e.target.value as typeof imgLsbChannels)}
                        className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value="RGB">RGB</option>
                        <option value="RGBA">RGBA</option>
                        <option value="BGR">BGR</option>
                        <option value="R">R only</option>
                        <option value="G">G only</option>
                        <option value="B">B only</option>
                      </select>
                    </div>
                    <div className="w-20">
                      <label className="mb-1 block text-[11px] text-slate-400">Bit (0-7)</label>
                      <Input
                        type="number"
                        min={0}
                        max={7}
                        value={imgBitPlane}
                        onChange={(e) =>
                          setImgBitPlane(Math.max(0, Math.min(7, Number(e.target.value) || 0)))
                        }
                        className="py-1 text-xs"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Bit Order</label>
                      <select
                        aria-label="LSB bit order"
                        value={imgBitOrder}
                        onChange={(e) => setImgBitOrder(e.target.value as typeof imgBitOrder)}
                        className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value="msb_first">MSB First</option>
                        <option value="lsb_first">LSB First</option>
                      </select>
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">Scan Order</label>
                      <select
                        aria-label="LSB pixel order"
                        value={imgPixelOrder}
                        onChange={(e) => setImgPixelOrder(e.target.value as typeof imgPixelOrder)}
                        className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                      >
                        <option value="row_major">Row-Major</option>
                        <option value="column_major">Column-Major</option>
                      </select>
                    </div>
                    <div className="w-28">
                      <label className="mb-1 block text-[11px] text-slate-400">Bytes (≤16K)</label>
                      <Input
                        type="number"
                        min={64}
                        max={16384}
                        value={imgMaxBytes}
                        onChange={(e) =>
                          setImgMaxBytes(Math.max(64, Math.min(16384, Number(e.target.value) || 4096)))
                        }
                        className="py-1 text-xs"
                      />
                    </div>
                  </>
                ) : null}

                {imgMode === "gif_frames" ? (
                  <div className="w-28">
                    <label className="mb-1 block text-[11px] text-slate-400">Max Frames</label>
                    <Input
                      type="number"
                      min={1}
                      max={32}
                      value={imgMaxFrames}
                      onChange={(e) =>
                        setImgMaxFrames(Math.max(1, Math.min(32, Number(e.target.value) || 16)))
                      }
                      className="py-1 text-xs"
                    />
                  </div>
                ) : null}

                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() =>
                    void runOperation(async (ctx) => {
                      const res = await api.forensicsImage(ctx.challengeId, ctx.fileId, {
                        mode: imgMode,
                        channel: imgChannel,
                        channels: imgLsbChannels,
                        bit_plane: imgBitPlane,
                        bit_order: imgBitOrder,
                        pixel_order: imgPixelOrder,
                        max_output_bytes: imgMaxBytes,
                        max_frames: imgMaxFrames,
                      });
                      if (!ctx.isCurrent()) return;
                      setImgState({
                        challengeId: ctx.challengeId,
                        fileId: ctx.fileId,
                        filename: ctx.filename,
                        data: res,
                      });
                      recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                    })
                  }
                >
                  <Eye className="h-3.5 w-3.5" />
                  Run Image Inspection
                </Button>
              </div>

              {imgRes ? (
                <div className="space-y-3 text-xs">
                  {imgRes.visual_redaction_limitation ? (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200"
                    >
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                      <span>{imgRes.visual_redaction_limitation}</span>
                    </div>
                  ) : null}

                  {imgRes.mode === "png_chunks" && imgRes.chunks ? (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="cyan">Chunks: {imgRes.chunk_count}</Badge>
                        <Badge tone={(imgRes.invalid_crc_count ?? 0) > 0 ? "danger" : "success"}>
                          Invalid CRCs: {imgRes.invalid_crc_count ?? 0}
                        </Badge>
                        {(imgRes.trailing_bytes_after_iend ?? 0) > 0 ? (
                          <Badge tone="warn">
                            Trailing after IEND: {imgRes.trailing_bytes_after_iend} B
                          </Badge>
                        ) : null}
                      </div>
                      <div className="max-h-72 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px]">
                        {imgRes.chunks.map((ch) => (
                          <div key={ch.index} className="border-b border-slate-900 py-1">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-cyan-300">
                                #{ch.index} {ch.offset_hex} [{ch.type}] len={ch.length}
                              </span>
                              <Badge tone={ch.crc_valid ? "success" : "danger"}>
                                {ch.crc_valid
                                  ? `CRC OK (${ch.expected_crc_hex ?? ""})`
                                  : `CRC MISMATCH (stored ${ch.expected_crc_hex ?? "?"} != calc ${ch.computed_crc_hex ?? "?"})`}
                              </Badge>
                            </div>
                            {ch.text_value !== undefined ? (
                              <div className="mt-1 text-slate-300">
                                {ch.text_keyword}: {ch.text_value}
                                {ch.text_truncated ? " [TRUNCATED]" : ""}
                              </div>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}

                  {imgRes.mode === "ihdr_repair" ? (
                    <RaisedPanel className="space-y-2 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={imgRes.repair_succeeded ? "success" : "danger"}>
                            {imgRes.repair_succeeded
                              ? `Recovered: ${imgRes.recovered_width}x${imgRes.recovered_height} (${imgRes.recovery_method})`
                              : "IHDR Unrecovered"}
                          </Badge>
                          <span className="font-mono text-[11px] text-slate-400">
                            Original: {imgRes.original_width}x{imgRes.original_height} · Tested:{" "}
                            {imgRes.crc_iterations_tested} pairs
                          </span>
                        </div>
                        {activeImg ? (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                              variant="secondary"
                              disabled={busySaveKey !== null}
                              className="px-2 py-1 text-[11px]"
                              onClick={() =>
                                void saveForensicsFinding(
                                  activeImg,
                                  `PNG IHDR Repair (${activeImg.filename})`,
                                  `Original dimensions: ${imgRes.original_width}x${imgRes.original_height}\nRecovered dimensions: ${imgRes.recovered_width}x${imgRes.recovered_height}\nMethod: ${imgRes.recovery_method}\nRepaired IHDR hex: ${imgRes.repaired_ihdr_data_hex}`,
                                )
                              }
                            >
                              Save Repair Finding
                            </Button>
                            <Button
                              variant="ghost"
                              disabled={busySaveKey !== null}
                              className="px-2 py-1 text-[11px]"
                              onClick={() =>
                                void saveForensicsNote(
                                  activeImg,
                                  `PNG IHDR Repair Note (${activeImg.filename})`,
                                  `Original dimensions: ${imgRes.original_width}x${imgRes.original_height}\nRecovered dimensions: ${imgRes.recovered_width}x${imgRes.recovered_height}\nMethod: ${imgRes.recovery_method}\nRepaired IHDR hex: ${imgRes.repaired_ihdr_data_hex}`,
                                )
                              }
                            >
                              Save Note
                            </Button>
                          </div>
                        ) : null}
                      </div>
                      {isSafePngDataUrl(imgRes.preview_data_url) ? (
                        <img
                          src={imgRes.preview_data_url}
                          alt="Ephemeral repaired PNG preview"
                          className="max-h-80 rounded border border-slate-700 bg-slate-950 object-contain"
                        />
                      ) : null}
                    </RaisedPanel>
                  ) : null}

                  {imgRes.mode === "bit_plane" && isSafePngDataUrl(imgRes.preview_data_url) ? (
                    <RaisedPanel className="space-y-2 p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="cyan">
                          Channel {imgRes.channel} · Bit Plane {imgRes.bit_plane}
                        </Badge>
                        <Badge tone="neutral">Ones ratio: {imgRes.ones_ratio}</Badge>
                        {(imgRes.digital_lsb_flags_scrubbed ?? 0) > 0 ? (
                          <Badge tone="success">
                            Scrubbed {imgRes.digital_lsb_flags_scrubbed} digital LSB flag span(s)
                          </Badge>
                        ) : null}
                      </div>
                      <img
                        src={imgRes.preview_data_url}
                        alt={`Bit plane ${imgRes.bit_plane} (${imgRes.channel})`}
                        className="max-h-96 rounded border border-slate-700 bg-slate-950 object-contain"
                      />
                    </RaisedPanel>
                  ) : null}

                  {imgRes.mode === "lsb_extract" ? (
                    <RaisedPanel className="space-y-2 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone="cyan">
                            {imgRes.channels} plane {imgRes.bit_plane} ({imgRes.bit_order},{" "}
                            {imgRes.pixel_order})
                          </Badge>
                          <Badge tone="neutral">Printable: {imgRes.printable_ratio}</Badge>
                          {(imgRes.redacted_spans_count ?? 0) > 0 ? (
                            <Badge tone="success">
                              Redacted {imgRes.redacted_spans_count} flag span(s)
                            </Badge>
                          ) : null}
                        </div>
                        {activeImg ? (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                              variant="secondary"
                              disabled={busySaveKey !== null}
                              className="px-2 py-1 text-[11px]"
                              onClick={() =>
                                void saveForensicsFinding(
                                  activeImg,
                                  `LSB Bitstream (${activeImg.filename})`,
                                  `Params: ${imgRes.channels} bit=${imgRes.bit_plane} ${imgRes.bit_order} ${imgRes.pixel_order}\nASCII Preview:\n${(imgRes.utf8_preview ?? "").slice(0, 800)}`,
                                )
                              }
                            >
                              Save LSB Finding
                            </Button>
                            <Button
                              variant="ghost"
                              disabled={busySaveKey !== null}
                              className="px-2 py-1 text-[11px]"
                              onClick={() =>
                                void saveForensicsNote(
                                  activeImg,
                                  `LSB Bitstream Note (${activeImg.filename})`,
                                  `Params: ${imgRes.channels} bit=${imgRes.bit_plane} ${imgRes.bit_order} ${imgRes.pixel_order}\nASCII Preview:\n${(imgRes.utf8_preview ?? "").slice(0, 800)}`,
                                )
                              }
                            >
                              Save Note
                            </Button>
                          </div>
                        ) : null}
                      </div>
                      <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-200">
                        {imgRes.utf8_preview}
                      </pre>
                    </RaisedPanel>
                  ) : null}

                  {imgRes.mode === "palette" ? (
                    <RaisedPanel className="space-y-2 p-3">
                      <div className="font-semibold text-slate-200">
                        Palette Entries: {imgRes.palette_entries ?? 0}
                      </div>
                      {imgRes.colors && imgRes.colors.length > 0 ? (
                        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 md:grid-cols-8">
                          {imgRes.colors.map((c) => (
                            <div
                              key={c.index}
                              className="flex items-center gap-1.5 rounded border border-slate-800 bg-[#06090E] p-1 font-mono text-[10px]"
                            >
                              <span
                                className="h-4 w-4 shrink-0 rounded border border-slate-700"
                                style={{ backgroundColor: c.hex }}
                              />
                              <span className="text-slate-300">
                                #{c.index} {c.hex}
                              </span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="text-slate-400">Image has no indexed color palette.</div>
                      )}
                    </RaisedPanel>
                  ) : null}

                  {imgRes.mode === "gif_frames" && imgRes.frames ? (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:grid-cols-4">
                      {imgRes.frames.map((fr) => (
                        <RaisedPanel key={fr.frame_index} className="space-y-1.5 p-2">
                          <div className="flex items-center justify-between font-mono text-[11px]">
                            <span className="text-cyan-300">Frame #{fr.frame_index}</span>
                            <span className="text-slate-400">{fr.duration_ms} ms</span>
                          </div>
                          {isSafePngDataUrl(fr.preview_data_url) ? (
                            <img
                              src={fr.preview_data_url}
                              alt={`GIF frame ${fr.frame_index}`}
                              className="h-36 w-full rounded border border-slate-800 bg-slate-950 object-contain"
                            />
                          ) : null}
                          {fr.comment ? (
                            <div className="truncate font-mono text-[10px] text-amber-300">
                              {fr.comment}
                            </div>
                          ) : null}
                        </RaisedPanel>
                      ))}
                    </div>
                  ) : null}

                  <div className="text-[11px] text-slate-500">{imgRes.limitations}</div>
                </div>
              ) : null}
            </Panel>
          ) : null}

          {/* TAB 6: Audio Stego (WAV & Spectrogram) */}
          {tab === "audio" ? (
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-end gap-2">
                <div className="w-20">
                  <label className="mb-1 block text-[11px] text-slate-400">Channel</label>
                  <Input
                    type="number"
                    min={0}
                    max={7}
                    value={audChannel}
                    onChange={(e) => setAudChannel(Math.max(0, Math.min(7, Number(e.target.value) || 0)))}
                    className="py-1 text-xs"
                  />
                </div>
                <div className="w-24">
                  <label className="mb-1 block text-[11px] text-slate-400">Start (sec)</label>
                  <Input
                    type="number"
                    min={0}
                    step="0.5"
                    value={audStartSec}
                    onChange={(e) => setAudStartSec(Math.max(0, Number(e.target.value) || 0))}
                    className="py-1 text-xs"
                  />
                </div>
                <div className="w-28">
                  <label className="mb-1 block text-[11px] text-slate-400">Window (≤60s)</label>
                  <Input
                    type="number"
                    min={0.5}
                    max={60}
                    step="0.5"
                    value={audDurationSec}
                    onChange={(e) =>
                      setAudDurationSec(Math.max(0.1, Math.min(60, Number(e.target.value) || 15)))
                    }
                    className="py-1 text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">FFT Window</label>
                  <select
                    aria-label="STFT window size"
                    value={audNperseg}
                    onChange={(e) => setAudNperseg(Number(e.target.value) as typeof audNperseg)}
                    className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    <option value={256}>256</option>
                    <option value={512}>512</option>
                    <option value={1024}>1024</option>
                    <option value={2048}>2048</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Colormap</label>
                  <select
                    aria-label="Spectrogram colormap"
                    value={audColormap}
                    onChange={(e) => setAudColormap(e.target.value as typeof audColormap)}
                    className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    <option value="viridis">Viridis</option>
                    <option value="magma">Magma</option>
                    <option value="grayscale">Grayscale</option>
                  </select>
                </div>
                <div className="w-20">
                  <label className="mb-1 block text-[11px] text-slate-400">LSB Bit (0-7)</label>
                  <Input
                    type="number"
                    min={0}
                    max={7}
                    value={audBitPlane}
                    onChange={(e) =>
                      setAudBitPlane(Math.max(0, Math.min(7, Number(e.target.value) || 0)))
                    }
                    className="py-1 text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">LSB Bit Order</label>
                  <select
                    aria-label="Audio LSB bit order"
                    value={audBitOrder}
                    onChange={(e) => setAudBitOrder(e.target.value as typeof audBitOrder)}
                    className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                  >
                    <option value="msb_first">MSB First</option>
                    <option value="lsb_first">LSB First</option>
                  </select>
                </div>
                <div className="w-24">
                  <label className="mb-1 block text-[11px] text-slate-400">LSB Bytes</label>
                  <Input
                    type="number"
                    min={64}
                    max={16384}
                    value={audMaxBytes}
                    onChange={(e) =>
                      setAudMaxBytes(Math.max(64, Math.min(16384, Number(e.target.value) || 4096)))
                    }
                    className="py-1 text-xs"
                  />
                </div>
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() =>
                    void runOperation(async (ctx) => {
                      const res = await api.forensicsAudio(ctx.challengeId, ctx.fileId, {
                        mode: "inspect",
                        channel: audChannel,
                        start_sec: audStartSec,
                        duration_sec: audDurationSec,
                      });
                      if (!ctx.isCurrent()) return;
                      setAudInspectState({
                        challengeId: ctx.challengeId,
                        fileId: ctx.fileId,
                        filename: ctx.filename,
                        data: res,
                      });
                      recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                    })
                  }
                >
                  Inspect WAV & Envelope
                </Button>
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() =>
                    void runOperation(async (ctx) => {
                      const res = await api.forensicsAudio(ctx.challengeId, ctx.fileId, {
                        mode: "lsb_extract",
                        channel: audChannel,
                        start_sec: audStartSec,
                        bit_plane: audBitPlane,
                        bit_order: audBitOrder,
                        max_output_bytes: audMaxBytes,
                      });
                      if (!ctx.isCurrent()) return;
                      setAudLsbState({
                        challengeId: ctx.challengeId,
                        fileId: ctx.fileId,
                        filename: ctx.filename,
                        data: res,
                      });
                      recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                    })
                  }
                >
                  Extract PCM LSB
                </Button>
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() =>
                    void runOperation(async (ctx) => {
                      const res = await api.forensicsAudio(ctx.challengeId, ctx.fileId, {
                        mode: "spectrogram",
                        channel: audChannel,
                        start_sec: audStartSec,
                        duration_sec: audDurationSec,
                        nperseg: audNperseg,
                        colormap: audColormap,
                      });
                      if (!ctx.isCurrent()) return;
                      setAudSpecState({
                        challengeId: ctx.challengeId,
                        fileId: ctx.fileId,
                        filename: ctx.filename,
                        data: res,
                      });
                      recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                    })
                  }
                >
                  Render Ephemeral Spectrogram
                </Button>
              </div>

              {activeAudInspect && audInspectRes ? (
                <RaisedPanel className="space-y-3 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="cyan">{audInspectRes.wav_meta.format_name}</Badge>
                      <Badge tone="neutral">
                        {audInspectRes.wav_meta.channels} ch · {audInspectRes.wav_meta.sample_rate_hz} Hz ·{" "}
                        {audInspectRes.wav_meta.bits_per_sample}-bit
                      </Badge>
                      <Badge tone="neutral">Duration: {audInspectRes.wav_meta.duration_sec}s</Badge>
                      {(audInspectRes.wav_meta.trailing_bytes ?? 0) > 0 ? (
                        <Badge tone="warn">
                          Trailing RIFF bytes: {audInspectRes.wav_meta.trailing_bytes} B
                        </Badge>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="secondary"
                        disabled={busySaveKey !== null}
                        className="px-2 py-1 text-[11px]"
                        onClick={() =>
                          void saveForensicsFinding(
                            activeAudInspect,
                            `WAV Audio Inspection (${activeAudInspect.filename})`,
                            `Codec: ${audInspectRes.wav_meta.format_name}, ${audInspectRes.wav_meta.sample_rate_hz} Hz, ${audInspectRes.wav_meta.bits_per_sample}-bit, ${audInspectRes.wav_meta.duration_sec}s\nINFO tags: ${JSON.stringify(audInspectRes.info_tags)}`,
                          )
                        }
                      >
                        Save Audio Finding
                      </Button>
                      <Button
                        variant="ghost"
                        disabled={busySaveKey !== null}
                        className="px-2 py-1 text-[11px]"
                        onClick={() =>
                          void saveForensicsNote(
                            activeAudInspect,
                            `WAV Audio Note (${activeAudInspect.filename})`,
                            `Codec: ${audInspectRes.wav_meta.format_name}, ${audInspectRes.wav_meta.sample_rate_hz} Hz, ${audInspectRes.wav_meta.bits_per_sample}-bit, ${audInspectRes.wav_meta.duration_sec}s\nINFO tags: ${JSON.stringify(audInspectRes.info_tags)}`,
                          )
                        }
                      >
                        Save Note
                      </Button>
                    </div>
                  </div>

                  {audInspectRes.waveform_envelope && audInspectRes.waveform_envelope.length > 0 ? (
                    <div className="flex h-20 items-center gap-px overflow-hidden rounded border border-slate-800 bg-[#06090E] px-2">
                      {audInspectRes.waveform_envelope.slice(0, 160).map((pt, idx) => {
                        const amp = Math.max(4, Math.min(100, Math.round((pt.max - pt.min) * 50)));
                        return (
                          <div
                            key={idx}
                            style={{ height: `${amp}%` }}
                            className="flex-1 bg-cyan-400/70"
                            title={`t=${pt.t_sec}s rms=${pt.rms}`}
                          />
                        );
                      })}
                    </div>
                  ) : null}

                  {audInspectRes.info_tags && Object.keys(audInspectRes.info_tags).length > 0 ? (
                    <pre className="rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-300">
                      {JSON.stringify(audInspectRes.info_tags, null, 2)}
                    </pre>
                  ) : null}
                </RaisedPanel>
              ) : null}

              {isSafePngDataUrl(audSpecRes?.preview_data_url) ? (
                <RaisedPanel className="space-y-2 p-3 text-xs">
                  {audSpecRes.visual_redaction_limitation ? (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-200"
                    >
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                      <span>{audSpecRes.visual_redaction_limitation}</span>
                    </div>
                  ) : null}
                  <div className="flex flex-wrap items-center justify-between font-mono text-[11px] text-slate-400">
                    <span>
                      Window: {audSpecRes.window_start_sec}s ..{" "}
                      {(audSpecRes.window_start_sec + audSpecRes.window_duration_sec).toFixed(2)}s
                    </span>
                    <span>
                      Band: {audSpecRes.freq_min_hz} Hz – {audSpecRes.freq_max_hz} Hz (nperseg=
                      {audSpecRes.nperseg})
                    </span>
                  </div>
                  <img
                    src={audSpecRes.preview_data_url}
                    alt="Ephemeral WAV STFT spectrogram"
                    className="w-full max-w-3xl rounded border border-slate-700 bg-slate-950"
                  />
                </RaisedPanel>
              ) : null}

              {activeAudLsb && audLsbRes ? (
                <RaisedPanel className="space-y-2 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="cyan">
                        PCM LSB ch={audLsbRes.channel} bit={audLsbRes.bit_plane} ({audLsbRes.bit_order})
                      </Badge>
                      <Badge tone="neutral">
                        Bytes: {audLsbRes.extracted_bytes_count ?? 0} · Printable:{" "}
                        {audLsbRes.printable_ratio ?? 0}
                      </Badge>
                      {(audLsbRes.redacted_spans_count ?? 0) > 0 ? (
                        <Badge tone="success">
                          Redacted {audLsbRes.redacted_spans_count} flag span(s)
                        </Badge>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="secondary"
                        disabled={busySaveKey !== null}
                        className="px-2 py-1 text-[11px]"
                        onClick={() =>
                          void saveForensicsFinding(
                            activeAudLsb,
                            `Audio PCM LSB (${activeAudLsb.filename})`,
                            `Channel=${audLsbRes.channel}, bit=${audLsbRes.bit_plane}, order=${audLsbRes.bit_order}, start=${audLsbRes.window_start_sec}s\nASCII Preview:\n${(audLsbRes.utf8_preview ?? "").slice(0, 800)}`,
                          )
                        }
                      >
                        Save Audio LSB Finding
                      </Button>
                      <Button
                        variant="ghost"
                        disabled={busySaveKey !== null}
                        className="px-2 py-1 text-[11px]"
                        onClick={() =>
                          void saveForensicsNote(
                            activeAudLsb,
                            `Audio PCM LSB Note (${activeAudLsb.filename})`,
                            `Channel=${audLsbRes.channel}, bit=${audLsbRes.bit_plane}, order=${audLsbRes.bit_order}, start=${audLsbRes.window_start_sec}s\nASCII Preview:\n${(audLsbRes.utf8_preview ?? "").slice(0, 800)}`,
                          )
                        }
                      >
                        Save Note
                      </Button>
                    </div>
                  </div>
                  <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-200">
                    {audLsbRes.utf8_preview}
                  </pre>
                  <div className="text-[11px] text-slate-500">{audLsbRes.limitations}</div>
                </RaisedPanel>
              ) : null}
            </Panel>
          ) : null}

          {/* TAB 7: Network (PCAP / PCAPNG) & Offline TShark */}
          {tab === "pcap" ? (
            <div className="space-y-4">
              <Panel className="space-y-4 p-4">
                <div className="flex flex-wrap items-end justify-between gap-2">
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="w-32">
                      <label className="mb-1 block text-[11px] text-slate-400">Max Packets (≤10K)</label>
                      <Input
                        type="number"
                        min={1}
                        max={10000}
                        value={pcapMaxPackets}
                        onChange={(e) =>
                          setPcapMaxPackets(Math.max(1, Math.min(10000, Number(e.target.value) || 5000)))
                        }
                        className="py-1 text-xs"
                      />
                    </div>
                    <Button
                      variant="primary"
                      disabled={busy}
                      onClick={() =>
                        void runOperation(async (ctx) => {
                          const res = await api.forensicsPcap(ctx.challengeId, ctx.fileId, {
                            mode: "summary",
                            max_packets: pcapMaxPackets,
                          });
                          if (!ctx.isCurrent()) return;
                          setPcapSummaryState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: res,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, res.masked_flags);
                        })
                      }
                    >
                      <Search className="h-3.5 w-3.5" />
                      Inspect PCAP / PCAPNG
                    </Button>
                  </div>

                  {activePcapSummary && pcapSummaryRes ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="secondary"
                        disabled={busySaveKey !== null}
                        className="px-2.5 py-1 text-xs"
                        onClick={() =>
                          void saveForensicsFinding(
                            activePcapSummary,
                            `PCAP Summary (${activePcapSummary.filename})`,
                            `Container: ${pcapSummaryRes.container}, Packets: ${pcapSummaryRes.packets_scanned}\nProtocols: ${JSON.stringify(pcapSummaryRes.protocol_counts)}\nDNS events: ${pcapSummaryRes.dns_events?.length ?? 0}, HTTP events: ${pcapSummaryRes.http_events?.length ?? 0}, TLS SNI: ${pcapSummaryRes.tls_events?.length ?? 0}`,
                          )
                        }
                      >
                        <FilePlus2 className="h-3.5 w-3.5" />
                        Save PCAP Finding
                      </Button>
                      <Button
                        variant="ghost"
                        disabled={busySaveKey !== null}
                        className="px-2.5 py-1 text-xs"
                        onClick={() =>
                          void saveForensicsNote(
                            activePcapSummary,
                            `PCAP Summary Note (${activePcapSummary.filename})`,
                            `Container: ${pcapSummaryRes.container}, Packets: ${pcapSummaryRes.packets_scanned}\nProtocols: ${JSON.stringify(pcapSummaryRes.protocol_counts)}\nDNS events: ${pcapSummaryRes.dns_events?.length ?? 0}, HTTP events: ${pcapSummaryRes.http_events?.length ?? 0}, TLS SNI: ${pcapSummaryRes.tls_events?.length ?? 0}`,
                          )
                        }
                      >
                        <FileText className="h-3.5 w-3.5" />
                        Save Note
                      </Button>
                    </div>
                  ) : null}
                </div>

                {pcapSummaryRes ? (
                  <div className="space-y-3 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="cyan">{pcapSummaryRes.container.toUpperCase()}</Badge>
                      <Badge tone="neutral">
                        Packets: {pcapSummaryRes.packets_scanned} ({pcapSummaryRes.captured_bytes_scanned} B)
                      </Badge>
                      {Object.entries(pcapSummaryRes.protocol_counts ?? {}).map(([proto, cnt]) => (
                        <Badge key={proto} tone="violet">
                          {proto}: {cnt}
                        </Badge>
                      ))}
                    </div>

                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      <RaisedPanel className="space-y-1.5 p-3">
                        <div className="font-semibold text-slate-200">
                          Streams ({pcapSummaryRes.streams?.length ?? 0})
                        </div>
                        <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px]">
                          {(pcapSummaryRes.streams ?? []).map((st) => (
                            <div
                              key={st.stream_index}
                              className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-[#06090E] px-2 py-1"
                            >
                              <span className="truncate text-slate-200">
                                #{st.stream_index} {st.protocol} {st.client} → {st.server} (
                                {st.payload_bytes} B)
                              </span>
                              <Button
                                variant="ghost"
                                className="px-2 py-0.5 text-[10px]"
                                onClick={() => {
                                  setPcapStreamIdx(st.stream_index);
                                  const followSeq = slotTrackerRef.current.begin("pcap_follow");
                                  void runOperation(
                                    async (ctx) => {
                                      const sres = await api.forensicsPcap(ctx.challengeId, ctx.fileId, {
                                        mode: "stream",
                                        max_packets: pcapMaxPackets,
                                        stream_index: st.stream_index,
                                        direction: pcapDirection,
                                      });
                                      if (!ctx.isCurrent()) {
                                        return;
                                      }
                                      setPcapStreamState({
                                        challengeId: ctx.challengeId,
                                        fileId: ctx.fileId,
                                        filename: ctx.filename,
                                        data: sres,
                                      });
                                      recordMaskedFlagsForChallenge(ctx.challengeId, sres.masked_flags);
                                    },
                                    { name: "pcap_follow", seq: followSeq },
                                  );
                                }}
                              >
                                Follow
                              </Button>
                            </div>
                          ))}
                        </div>
                      </RaisedPanel>

                      <RaisedPanel className="space-y-1.5 p-3">
                        <div className="font-semibold text-slate-200">DNS / HTTP / TLS Metadata</div>
                        <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px] text-slate-300">
                          {(pcapSummaryRes.dns_events ?? []).map((d, idx) => (
                            <div key={`dns-${idx}`} className="border-b border-slate-900 py-0.5">
                              [DNS {d.qtype}] {d.queries.join(", ")}{" "}
                              {d.answers.length > 0 ? `-> ${d.answers.join(", ")}` : ""}
                            </div>
                          ))}
                          {(pcapSummaryRes.http_events ?? []).map((h, idx) => (
                            <div key={`http-${idx}`} className="border-b border-slate-900 py-0.5">
                              [HTTP]{" "}
                              {h.kind === "request"
                                ? `${h.method ?? ""} ${h.host ?? ""}${h.uri ?? ""}`
                                : `${h.status_code ?? ""} ${h.reason ?? ""}`}
                            </div>
                          ))}
                          {(pcapSummaryRes.tls_events ?? []).map((t, idx) => (
                            <div key={`tls-${idx}`} className="border-b border-slate-900 py-0.5">
                              [TLS SNI] {t.src} → {t.server_name}
                            </div>
                          ))}
                        </div>
                      </RaisedPanel>
                    </div>
                  </div>
                ) : null}

                {/* Stream Reassembly Controls */}
                <div className="flex flex-wrap items-end gap-2 border-t border-slate-800 pt-3">
                  <div className="w-28">
                    <label className="mb-1 block text-[11px] text-slate-400">Stream Index</label>
                    <Input
                      type="number"
                      min={0}
                      max={255}
                      value={pcapStreamIdx}
                      onChange={(e) =>
                        setPcapStreamIdx(Math.max(0, Math.min(255, Number(e.target.value) || 0)))
                      }
                      className="py-1 text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">Direction</label>
                    <select
                      aria-label="Stream direction"
                      value={pcapDirection}
                      onChange={(e) => setPcapDirection(e.target.value as typeof pcapDirection)}
                      className="rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1.5 text-xs text-slate-100"
                    >
                      <option value="both">Both Directions</option>
                      <option value="client_to_server">Client → Server</option>
                      <option value="server_to_client">Server → Client</option>
                    </select>
                  </div>
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() => {
                      const followSeq = slotTrackerRef.current.begin("pcap_follow");
                      void runOperation(
                        async (ctx) => {
                          const sres = await api.forensicsPcap(ctx.challengeId, ctx.fileId, {
                            mode: "stream",
                            max_packets: pcapMaxPackets,
                            stream_index: pcapStreamIdx,
                            direction: pcapDirection,
                          });
                          if (!ctx.isCurrent()) {
                            return;
                          }
                          setPcapStreamState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: sres,
                          });
                          recordMaskedFlagsForChallenge(ctx.challengeId, sres.masked_flags);
                        },
                        { name: "pcap_follow", seq: followSeq },
                      );
                    }}
                  >
                    Inspect Redacted Stream
                  </Button>
                </div>

                {pcapStreamRes ? (
                  <RaisedPanel className="space-y-2 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="text-cyan-300">
                        Stream #{pcapStreamRes.stream_index} ({pcapStreamRes.protocol}){" "}
                        {pcapStreamRes.client} ↔ {pcapStreamRes.server}
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-slate-400">
                          {pcapStreamRes.reassembled_bytes} B · redacted={pcapStreamRes.redacted_spans_count}
                        </span>
                        {activePcapStream ? (
                          <Button
                            variant="ghost"
                            disabled={busySaveKey !== null}
                            className="px-2 py-0.5 font-sans text-[11px]"
                            onClick={() =>
                              void saveForensicsNote(
                                activePcapStream,
                                `PCAP Stream #${pcapStreamRes.stream_index} Note (${activePcapStream.filename})`,
                                `Protocol: ${pcapStreamRes.protocol} (${pcapStreamRes.client} -> ${pcapStreamRes.server})\nReassembled bytes: ${pcapStreamRes.reassembled_bytes}\n\n${(pcapStreamRes.ascii_preview ?? "").slice(0, 800)}`,
                              )
                            }
                          >
                            <FileText className="h-3 w-3" />
                            Save Note
                          </Button>
                        ) : null}
                      </div>
                    </div>
                    <pre className="max-h-56 overflow-auto rounded border border-slate-800 bg-[#06090E] p-2 font-mono text-[11px] text-slate-200">
                      {pcapStreamRes.ascii_preview}
                    </pre>
                  </RaisedPanel>
                ) : null}

                {/* Allowlisted Offline TShark Job Runner */}
                <div className="space-y-3 border-t border-slate-800 pt-3">
                  <ToolParametersForm
                    toolId="tshark"
                    drafts={forensicsToolDrafts}
                    fieldErrors={forensicsToolErrors}
                    disabled={busy || !forensicsArchived.canSubmitJobs}
                    idPrefix="forensics-tshark"
                    onChangeDrafts={(updater) => {
                      setForensicsToolDrafts(updater);
                      setForensicsToolErrors({});
                    }}
                    onResetToolDraft={(tid) => {
                      setForensicsToolDrafts((prev) => resetSingleToolParamsDraft(prev, tid));
                      setForensicsToolErrors({});
                    }}
                  />
                  <div>
                    <Button
                      variant="secondary"
                      disabled={busy || !forensicsArchived.canSubmitJobs}
                      onClick={() => {
                        if (!forensicsArchived.canSubmitJobs) {
                          return;
                        }
                        const validated = validateAndBuildToolParams("tshark", forensicsToolDrafts);
                        if (!validated.valid) {
                          setForensicsToolErrors(validated.fieldErrors);
                          setError(validated.summaryError);
                          return;
                        }
                        setForensicsToolErrors({});
                        void runOperation(async (ctx) => {
                          const job = await api.submitJob(ctx.challengeId, {
                            tool_id: "tshark",
                            file_id: ctx.fileId,
                            params: validated.params,
                          });
                          if (!ctx.isCurrent()) return;
                          setTsharkJobState({
                            challengeId: ctx.challengeId,
                            fileId: ctx.fileId,
                            filename: ctx.filename,
                            data: job,
                          });
                        });
                      }}
                    >
                      <Play className="h-3.5 w-3.5" />
                      Run TShark Job
                    </Button>
                  </div>
                </div>
              </Panel>

              {tsharkJob ? (
                <div className="space-y-2">
                  {isActiveForensicsJobStatus(tsharkJob.status) ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200">
                      <span>
                        {tsharkPollTimedOut
                          ? `Still running (${tsharkJob.status}) — polling paused after timeout.`
                          : `TShark job ${tsharkJob.status} — polling live status...`}
                      </span>
                      <div className="flex items-center gap-2">
                        {tsharkPollTimedOut ? (
                          <Button
                            variant="secondary"
                            className="px-2 py-0.5 text-xs"
                            onClick={() => {
                              setTsharkPollTimedOut(false);
                              setTsharkPollNonce((n) => n + 1);
                            }}
                          >
                            Resume polling
                          </Button>
                        ) : null}
                        <Button
                          variant="ghost"
                          className="px-2 py-0.5 text-xs"
                          onClick={() => void handleCancelForensicsJob("tshark", tsharkJob.id)}
                        >
                          Cancel Job
                        </Button>
                      </div>
                    </div>
                  ) : null}
                  <OutputDock job={tsharkJob} />
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
